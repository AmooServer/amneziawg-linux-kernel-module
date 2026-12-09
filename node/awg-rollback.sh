#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# AmooPG 1-Command Zero-gkos-Impact Kernel AmneziaWG Rollback
# Invariants:
#   - NEVER reads, copies, or edits .env or secret files
#   - NEVER restarts the whole node Docker container
#   - NEVER restarts or drops gkos, wireguard, or xray workers
# Exit codes: 1 not root; 3 links or refcnt did not drain; 4 unload failed; 6 a non-AmneziaWG worker
# changed, or gkos links exist and no non-AmneziaWG worker was found (nothing changed then);
# 7 a former interface did not return as userspace tun; 8 a network namespace could not be read
# before any change.

set -euo pipefail

AWG_NODE_BIN="${AWG_NODE_BIN:-/usr/local/sbin/awg-node}"
AWG_SYS_MODULE_DIR="${AWG_SYS_MODULE_DIR:-/sys/module/amneziawg}"
AWG_PROC_DIR="${AWG_PROC_DIR:-/proc}"
AWG_RUN_NETNS_DIR="${AWG_RUN_NETNS_DIR:-/run/netns}"
AWG_IP="${AWG_IP:-ip}"
AWG_NSENTER="${AWG_NSENTER:-nsenter}"
AWG_DOCKER="${AWG_DOCKER:-docker}"
AWG_CONTAINER_PID="${AWG_CONTAINER_PID:-}"
AWG_ROLLBACK_WAIT_SEC="${AWG_ROLLBACK_WAIT_SEC:-30}"
AWG_ROLLBACK_TUN_WAIT_SEC="${AWG_ROLLBACK_TUN_WAIT_SEC:-15}"

if [ "${AWG_ALLOW_NONROOT_TEST:-0}" != "1" ] && [ "$(id -u)" -ne 0 ]; then
	echo "awg-rollback.sh: must be run as root (next step: re-run via 'sudo /usr/local/sbin/awg-rollback.sh')" >&2
	exit 1
fi

# Print "<ns_ref>\t<ifname>" for each `ip -o link show` line in $2.
print_link_names() {
	local ns_ref="$1" out="$2" line ifname
	[ -n "$out" ] || return 0
	while IFS= read -r line; do
		ifname=$(printf '%s\n' "$line" | awk -F': ' '{sub(/@.*/, "", $2); print $2}')
		[ -n "$ifname" ] && printf '%s\t%s\n' "$ns_ref" "$ifname"
	done <<EOF
$out
EOF
	return 0
}

# Print up to five namespace paths that cannot be read, for the operator message of a stopped
# rollback (round 4, P3-1). Paths into the host namespace, read directly, are skipped,
# as is a namespace that another path could read; each namespace is read and named once.
unreadable_netns_paths() {
	local p id host_id="" ok_ids=" " bad_ids=" " bad="" n=0 k=0
	if [ -e "${AWG_PROC_DIR}/1/ns/net" ]; then
		host_id=$(stat -L -c '%d:%i' "${AWG_PROC_DIR}/1/ns/net" 2>/dev/null || true)
	fi
	if ! command -v "$AWG_NSENTER" >/dev/null 2>&1; then
		printf '%s\n' "nsenter not found"
		return 0
	fi
	for p in "${AWG_RUN_NETNS_DIR}"/* "${AWG_PROC_DIR}"/[0-9]*/ns/net; do
		[ -e "$p" ] || continue
		id=$(stat -L -c '%d:%i' "$p" 2>/dev/null || true)
		if [ -z "$id" ]; then
			k=$((k + 1))
			id="nostat${k}"
		fi
		if [ -n "$host_id" ] && [ "$id" = "$host_id" ]; then
			continue
		fi
		case "$ok_ids" in
			*" ${id} "*) continue ;;
		esac
		if "$AWG_NSENTER" --net="$p" "$AWG_IP" -o link show type amneziawg >/dev/null 2>&1; then
			ok_ids="${ok_ids}${id} "
			continue
		fi
		[ -e "$p" ] || continue
		case "$bad_ids" in
			*" ${id} "*) ;;
			*)
				bad_ids="${bad_ids}${id} "
				bad="${bad}${id} ${p}
"
				;;
		esac
	done
	# As in the scan, a namespace is unreadable only when no path to it could be read.
	while read -r id p; do
		[ -n "$id" ] || continue
		case "$ok_ids" in
			*" ${id} "*) continue ;;
		esac
		printf '%s\n' "$p"
		n=$((n + 1))
		if [ "$n" -ge 5 ]; then
			break
		fi
	done <<-AWG_UNREADABLE_LIST
	$bad
	AWG_UNREADABLE_LIST
	return 0
}

# Enumerate "<ns_ref>\t<ifname>" across host netns, /run/netns/*, and /proc/[0-9]*/ns/net (BUG-11).
# Returns 1 when the host read fails or a namespace that still exists could not be read
# (HOST-R3-06): the list is then incomplete and must not be read as "no links".
list_links_all_netns() {
	local kind="$1"
	local seen=" " failed=" " scan_rc=0 have_nsenter=0 host_id=""
	local ns_path ns_id out

	if [ -e "${AWG_PROC_DIR}/1/ns/net" ]; then
		host_id=$(stat -L -c '%d:%i' "${AWG_PROC_DIR}/1/ns/net" 2>/dev/null || true)
	elif [ -e "${AWG_PROC_DIR}/self/ns/net" ]; then
		host_id=$(stat -L -c '%d:%i' "${AWG_PROC_DIR}/self/ns/net" 2>/dev/null || true)
	fi
	[ -n "$host_id" ] && seen=" ${host_id} "

	if out=$("$AWG_IP" -o link show type "$kind" 2>/dev/null); then
		print_link_names host "$out"
	else
		scan_rc=1
	fi

	command -v "$AWG_NSENTER" >/dev/null 2>&1 && have_nsenter=1
	local batch=() stat_lines="" p
	for p in "${AWG_RUN_NETNS_DIR}"/* "${AWG_PROC_DIR}"/[0-9]*/ns/net; do
		[ -e "$p" ] || continue
		batch+=("$p")
		if [ "${#batch[@]}" -ge 200 ]; then
			stat_lines="${stat_lines}$(stat -L -c $'%d:%i\t%n' "${batch[@]}" 2>/dev/null || true)"$'\n'
			batch=()
		fi
	done
	if [ "${#batch[@]}" -gt 0 ]; then
		stat_lines="${stat_lines}$(stat -L -c $'%d:%i\t%n' "${batch[@]}" 2>/dev/null || true)"$'\n'
	fi
	while IFS=$'\t' read -r ns_id ns_path; do
		[ -n "$ns_id" ] && [ -n "$ns_path" ] || continue
		case "$seen" in
			*" ${ns_id} "*) continue ;;
		esac
		if [ "$have_nsenter" -eq 1 ] && \
		   out=$("$AWG_NSENTER" --net="$ns_path" "$AWG_IP" -o link show type "$kind" 2>/dev/null); then
			seen="${seen}${ns_id} "
			print_link_names "$ns_path" "$out"
		elif [ -e "$ns_path" ]; then
			failed="${failed}${ns_id} "
		fi
	done <<EOF
$stat_lines
EOF
	for ns_id in $failed; do
		case "$seen" in
			*" ${ns_id} "*) ;;
			*) scan_rc=1 ;;
		esac
	done
	return "$scan_rc"
}

# Print the number of <kind> links in every namespace; returns 1 when the scan was incomplete.
count_links_all_netns() {
	local kind="$1"
	local entries scan_rc=0
	entries=$(list_links_all_netns "$kind") || scan_rc=1
	if [ -z "$entries" ]; then
		printf '0\n'
	else
		printf '%s\n' "$entries" | wc -l | tr -d '[:space:]'
	fi
	return "$scan_rc"
}

read_refcnt() {
	if [ -r "$AWG_SYS_MODULE_DIR/refcnt" ]; then
		local rc
		rc=$(tr -d '[:space:]' < "$AWG_SYS_MODULE_DIR/refcnt" 2>/dev/null || echo 0)
		case "$rc" in
			''|*[!0-9-]*) printf '0\n' ;;
			*) printf '%s\n' "$rc" ;;
		esac
	else
		printf '0\n'
	fi
}

pid_starttime() {
	local pid="$1"
	local stat_file="${AWG_PROC_DIR}/${pid}/stat"
	[ -r "$stat_file" ] || { printf '0\n'; return 0; }
	local line rest
	line=$(cat "$stat_file" 2>/dev/null || true)
	[ -n "$line" ] || { printf '0\n'; return 0; }
	rest="${line##*) }"
	# Field 22 overall is field 20 after "(comm) "
	printf '%s\n' "$rest" | awk '{print ($20 != "" ? $20 : "0")}'
}

# True while <pid> is still the process that started at <starttime>: not exited, not a zombie, and
# its PID not reused.
pid_alive_since() {
	kill -0 "$1" 2>/dev/null || return 1
	local line rest
	line=$(cat "${AWG_PROC_DIR}/${1}/stat" 2>/dev/null) || return 1
	rest="${line##*) }"
	case "${rest%% *}" in
		Z|X|x) return 1 ;;
	esac
	[ "$(printf '%s\n' "$rest" | awk '{print $20}')" = "$2" ]
}

# True when <pid>, at its current start time, was in an AmneziaWG worker tree that step 2 terminated.
in_termed_tree() {
	case " ${AWG_TERMED_TREE:-} " in
		*" ${1}:"*) ;;
		*) return 1 ;;
	esac
	case " ${AWG_TERMED_TREE} " in
		*" ${1}:$(pid_starttime "$1") "*) return 0 ;;
	esac
	return 1
}

# Print one "pid:ppid" line per process in AWG_PROC_DIR. One awk pass over all status files, not one
# awk per file (a 1-vCPU host spent tens of seconds on the per-file loop). A process can exit between
# the glob and the read, and awk (mawk and gawk) aborts on an input file it cannot open, which would cut
# the map short; so awk reads each file with getline, which returns -1 for that file, and goes on.
build_parent_map() {
	local files=("${AWG_PROC_DIR}"/[0-9]*/status)
	awk 'BEGIN {
		for (i = 1; i < ARGC; i++) {
			f = ARGV[i]
			while ((getline line < f) > 0) {
				if (line ~ /^PPid:/) {
					pid = f
					sub("/status$", "", pid)
					sub(".*/", "", pid)
					split(line, a, /[ \t]+/)
					print pid ":" a[2]
					break
				}
			}
			close(f)
		}
		exit
	}' "${files[@]}" 2>/dev/null || true
}

# Print every descendant (children, grandchildren, ...) of the PIDs in $1 (space separated), one per line.
descendant_pids() {
	build_parent_map | awk -v roots="$1" '
		BEGIN {
			n = split(roots, r, " ")
			for (i = 1; i <= n; i++) if (r[i] != "") { seen[r[i]] = 1; q[++tail] = r[i] }
		}
		{
			split($0, kv, ":")
			children[kv[2]] = children[kv[2]] " " kv[1]
		}
		END {
			head = 1
			while (head <= tail) {
				cur = q[head++]
				m = split(children[cur], ch, " ")
				for (j = 1; j <= m; j++) {
					if (ch[j] != "" && !(ch[j] in seen)) {
						seen[ch[j]] = 1
						q[++tail] = ch[j]
						print ch[j]
					}
				}
			}
		}'
}

# Discover candidate PIDs strictly inside the node container's PID tree (A145-10).
discover_candidate_pids() {
	local roots=""
	if [ -n "$AWG_CONTAINER_PID" ]; then
		roots="$AWG_CONTAINER_PID"
	elif [ "$AWG_PROC_DIR" != "/proc" ]; then
		# Synthetic/isolated procfs test tree
		local d p
		for d in "${AWG_PROC_DIR}"/[0-9]*; do
			[ -d "$d" ] || continue
			p="${d##*/}"
			[ "$p" = "$$" ] && continue
			printf '%s\n' "$p"
		done
		return 0
	elif command -v "$AWG_DOCKER" >/dev/null 2>&1; then
		local cid cpid
		for cid in $("$AWG_DOCKER" ps -q 2>/dev/null || true); do
			cpid=$("$AWG_DOCKER" inspect --format '{{.State.Pid}}' "$cid" 2>/dev/null || true)
			case "$cpid" in
				''|0|*[!0-9]*) continue ;;
				*) roots="${roots} ${cpid}" ;;
			esac
		done
	fi

	if [ -n "$roots" ]; then
		# BFS walk over PPid relationships inside AWG_PROC_DIR starting from container root PID(s)
		local parent_map
		parent_map=$(build_parent_map)
		awk -v roots="$roots" '
			BEGIN {
				n = split(roots, r, " ")
				for (i = 1; i <= n; i++) if (r[i] != "") { in_tree[r[i]] = 1; q[++tail] = r[i] }
			}
			NF > 0 {
				split($0, kv, ":")
				child = kv[1]; par = kv[2]
				children[par] = children[par] " " child
			}
			END {
				head = 1
				while (head <= tail) {
					cur = q[head++]
					print cur
					m = split(children[cur], ch, " ")
					for (j = 1; j <= m; j++) {
						if (ch[j] != "" && !(ch[j] in in_tree)) {
							in_tree[ch[j]] = 1
							q[++tail] = ch[j]
						}
					}
				}
			}
		' <<EOF
$parent_map
EOF
		return 0
	fi

	# Fallback when running node outside Docker: restrict to container cgroups or 'node' binary processes.
	local cg_file pid comm
	for cg_file in "${AWG_PROC_DIR}"/[0-9]*/cgroup; do
		[ -r "$cg_file" ] || continue
		pid="${cg_file%/cgroup}"
		pid="${pid##*/}"
		[ "$pid" = "$$" ] && continue
		comm=""
		[ -r "${AWG_PROC_DIR}/${pid}/comm" ] && comm=$(tr -d '\r\n' < "${AWG_PROC_DIR}/${pid}/comm" 2>/dev/null || true)
		if grep -Eq '(docker|containerd|kubepods)' "$cg_file" 2>/dev/null || [ "$comm" = "node" ]; then
			printf '%s\n' "$pid"
		fi
	done
}

# Match worker PIDs by _PG_CORE_BACKEND=<type> without ever printing environ contents.
find_backend_pids() {
	local backend="$1"
	local pid env_file env_lines
	for pid in $(discover_candidate_pids); do
		[ "$pid" = "$$" ] && continue
		env_file="${AWG_PROC_DIR}/${pid}/environ"
		[ -r "$env_file" ] || continue
		env_lines=$(LC_ALL=C tr '\0' '\n' < "$env_file" 2>/dev/null || true)
		if grep -Fix "_PG_CORE_BACKEND=${backend}" <<< "$env_lines" >/dev/null; then
			printf '%s\n' "$pid"
		fi
	done | sort -nu | paste -sd ',' -
}

is_awg_worker_pid() {
	local pid="$1"
	local env_file="${AWG_PROC_DIR}/${pid}/environ"
	[ -r "$env_file" ] || return 1
	local env_lines
	env_lines=$(LC_ALL=C tr '\0' '\n' < "$env_file" 2>/dev/null || true)
	grep -Fix "_PG_CORE_BACKEND=amneziawg" <<< "$env_lines" >/dev/null
}

# Match all non-AmneziaWG core worker PIDs (_PG_CORE_WORKER=1 without _PG_CORE_BACKEND=amneziawg,
# or legacy/mock _PG_CORE_BACKEND=gamerkhaan|gkos|wireguard|xray) for HOST-R3-03 / SHR-R3-07.
find_non_awg_worker_pids() {
	local pid env_file env_lines awg_pids="" cand_pids="" desc=""
	for pid in $(discover_candidate_pids); do
		[ "$pid" = "$$" ] && continue
		env_file="${AWG_PROC_DIR}/${pid}/environ"
		[ -r "$env_file" ] || continue
		env_lines=$(LC_ALL=C tr '\0' '\n' < "$env_file" 2>/dev/null || true)
		if grep -Fix "_PG_CORE_BACKEND=amneziawg" <<< "$env_lines" >/dev/null; then
			awg_pids="${awg_pids} ${pid}"
			continue
		fi
		if grep -Fix "_PG_CORE_WORKER=1" <<< "$env_lines" >/dev/null || \
		   grep -Ei '^_PG_CORE_BACKEND=(gamerkhaan|gkos|wireguard|xray)$' <<< "$env_lines" >/dev/null; then
			# A process that has exited since the scan (no stat any more) is not a changed worker.
			[ -r "${AWG_PROC_DIR}/${pid}/stat" ] || continue
			cand_pids="${cand_pids} ${pid}"
		fi
	done
	[ -n "$cand_pids" ] || return 0
	# The AmneziaWG worker's own children (hev-socks5-tunnel, ...) carry _PG_CORE_WORKER=1 without a
	# backend tag. The rollback restarts that worker, so they get new PIDs; they are not non-AWG workers.
	[ -z "$awg_pids" ] || desc=" $(descendant_pids "$awg_pids" | tr '\n' ' ')"
	for pid in $cand_pids; do
		case "$desc" in
			*" ${pid} "*) continue ;;
		esac
		# In a terminated AmneziaWG worker's tree at SIGTERM (same PID and start time), even if
		# reparented since.
		if in_termed_tree "$pid"; then
			continue
		fi
		printf '%s\n' "$pid"
	done | sort -nu | paste -sd ',' -
}

# Return comma-separated "pid:starttime" signature for non-AWG worker stability tracking.
find_non_awg_worker_signatures() {
	local pids pid st out=""
	pids=$(find_non_awg_worker_pids)
	[ -n "$pids" ] || return 0
	local old_ifs="$IFS"
	IFS=','
	for pid in $pids; do
		[ -n "$pid" ] || continue
		st=$(pid_starttime "$pid")
		# Start time 0: the process exited after the PID list was taken; leave it out.
		[ "$st" != "0" ] || continue
		out="${out:+${out},}${pid}:${st}"
	done
	IFS="$old_ifs"
	printf '%s\n' "$out"
}

check_tun_with_gk_alias() {
	local ns_ref="$1"
	local ifname="$2"
	local detail=""
	if [ "$ns_ref" = "host" ]; then
		detail=$("$AWG_IP" -d link show dev "$ifname" 2>/dev/null || true)
	elif [ -e "$ns_ref" ]; then
		detail=$("$AWG_NSENTER" --net="$ns_ref" "$AWG_IP" -d link show dev "$ifname" 2>/dev/null || true)
	fi
	[ -n "$detail" ] || return 1
	grep -Eq '(^|[[:space:]])tun([[:space:]]|$)' <<< "$detail" || return 1
	grep -Fq 'alias gk:' <<< "$detail" || return 1
	return 0
}

SCAN_OK=1
# pid:starttime of every process in the AmneziaWG worker trees that step 2 terminates (internal; never
# read from the environment).
AWG_TERMED_TREE=""
GKOS_BEFORE=$(count_links_all_netns gkos) || SCAN_OK=0
NON_AWG_PID_BEFORE=$(find_non_awg_worker_pids)
NON_AWG_SIG_BEFORE=$(find_non_awg_worker_signatures)

FORMER_LINKS=$(list_links_all_netns amneziawg) || SCAN_OK=0

# HOST-R3-06: an incomplete scan cannot tell "no links" from "links in a namespace that could not
# be read"; while the module is loaded, stop before anything changes.
if [ "$SCAN_OK" -ne 1 ] && [ -d "$AWG_SYS_MODULE_DIR" ]; then
	UNREADABLE=$(unreadable_netns_paths | paste -sd ',' -)
	echo "FATAL: a network namespace could not be read (${UNREADABLE:-path unknown}), so the amneziawg and gkos link lists are incomplete; nothing was changed. Next step: check that 'ip' and 'nsenter' work as root for that path, then retry." >&2
	exit 8
fi

# H7 / HOST-R3-03: before AmneziaWG workers are stopped while gkos links exist, the non-AmneziaWG
# workers must be found, or the PID+starttime check in step 5 proves nothing.
if [ -d "$AWG_SYS_MODULE_DIR" ] && [ -n "$FORMER_LINKS" ] && [ "$GKOS_BEFORE" -gt 0 ] && \
   [ -z "$NON_AWG_SIG_BEFORE" ] && [ "${AWG_ROLLBACK_SKIP_GKOS_CHECK:-0}" != "1" ]; then
	echo "FATAL: ${GKOS_BEFORE} gkos link(s) exist but no non-AmneziaWG core worker was found in the node container's process tree; nothing was changed. Next step: set AWG_CONTAINER_PID to the node container's main PID and retry, or set AWG_ROLLBACK_SKIP_GKOS_CHECK=1 to roll back without the gkos worker check." >&2
	exit 6
fi

# 1. Always persist /var/lib/amneziawg/disabled and set /sys/module/amneziawg/parameters/enabled = N
"$AWG_NODE_BIN" disable

# BUG-07 / HOST-R3-08: Idempotent no-op when module is already unloaded OR 0 amneziawg links exist across all netns!
if [ ! -d "$AWG_SYS_MODULE_DIR" ] || [ -z "$FORMER_LINKS" ]; then
	if [ -d "$AWG_SYS_MODULE_DIR" ] && [ "$(read_refcnt)" -eq 0 ]; then
		"$AWG_NODE_BIN" stop >/dev/null 2>&1 || true
	fi
	if [ ! -d "$AWG_SYS_MODULE_DIR" ]; then
		KO_NOOP_STATE="unloaded"
	else
		KO_NOOP_STATE="loaded_disabled"
	fi
	GKOS_AFTER=$(count_links_all_netns gkos) || GKOS_AFTER="unknown"
	NON_AWG_PID_AFTER=$(find_non_awg_worker_pids)
	printf 'ROLLBACK_OK userspace=active amneziawg_ko=%s noop=true gkos_links=%s gkos_pid=%s\n' \
		"$KO_NOOP_STATE" "$GKOS_AFTER" "${NON_AWG_PID_AFTER:-none}"
	exit 0
fi

# 2. Send SIGTERM ONLY to isolated AmneziaWG worker process(es) inside the node container PID tree,
#    re-verifying _PG_CORE_BACKEND=amneziawg immediately before kill -TERM (HOST-R3-03).
AWG_PIDS=$(find_backend_pids amneziawg)
if [ -n "$AWG_PIDS" ]; then
	OLD_IFS="$IFS"
	IFS=','
	for pid in $AWG_PIDS; do
		if [ -n "$pid" ] && is_awg_worker_pid "$pid"; then
			# Record the worker and its children (pid:starttime) before the signal: step 4b waits for
			# them to exit, and step 5 never counts them as non-AWG workers, not even one that
			# outlives the worker and is reparented.
			for p in "$pid" $(descendant_pids "$pid" | paste -sd ',' -); do
				st=$(pid_starttime "$p")
				[ "$st" = "0" ] || AWG_TERMED_TREE="${AWG_TERMED_TREE} ${p}:${st}"
			done
			kill -TERM "$pid" 2>/dev/null || true
		fi
	done
	IFS="$OLD_IFS"
fi

# 3. Poll until all amneziawg netdevs across all netns are retired and module refcnt drops to 0
elapsed_ticks=0
max_ticks=$(( AWG_ROLLBACK_WAIT_SEC * 5 ))
while [ "$elapsed_ticks" -lt "$max_ticks" ]; do
	scan_ok=1
	awg_links=$(count_links_all_netns amneziawg) || scan_ok=0
	refcnt=$(read_refcnt)
	if [ "$scan_ok" -eq 1 ] && [ "$awg_links" -eq 0 ] && { [ ! -d "$AWG_SYS_MODULE_DIR" ] || [ "$refcnt" -eq 0 ]; }; then
		break
	fi
	sleep 0.2
	elapsed_ticks=$(( elapsed_ticks + 1 ))
done

scan_ok=1
awg_links=$(count_links_all_netns amneziawg) || scan_ok=0
refcnt=$(read_refcnt)
if [ "$scan_ok" -ne 1 ] || [ "$awg_links" -ne 0 ] || { [ -d "$AWG_SYS_MODULE_DIR" ] && [ "$refcnt" -ne 0 ]; }; then
	echo "FATAL: amneziawg still active after ${AWG_ROLLBACK_WAIT_SEC}s (links=${awg_links} scan_complete=${scan_ok} refcnt=${refcnt}). Next step: inspect 'awg-node status' and 'docker logs <node-container>' before retrying." >&2
	exit 3
fi

# 4. Unload amneziawg.ko cleanly via host crash-guard CLI
if ! "$AWG_NODE_BIN" stop; then
	echo "FATAL: 'awg-node stop' refused to unload amneziawg.ko (see its message above). Next step: run 'awg-node status' and retry the rollback." >&2
	exit 4
fi
if [ -d "$AWG_SYS_MODULE_DIR" ]; then
	echo "FATAL: amneziawg.ko still loaded at ${AWG_SYS_MODULE_DIR}. Next step: check 'dmesg | tail -n 50' and 'awg-node status'." >&2
	exit 4
fi

# 4b. Wait until every process recorded in step 2 has exited (a zombie counts as exited), bounded like
#     step 3. The AmneziaWG worker closes its userspace interfaces after its kernel link is gone, and
#     its children exit with it; a step 5 signature taken meanwhile caught an exiting child.
pending="${AWG_TERMED_TREE:-}"
wait_ticks=0
while :; do
	still=""
	for ent in $pending; do
		if pid_alive_since "${ent%%:*}" "${ent#*:}"; then
			still="${still} ${ent}"
		fi
	done
	pending="$still"
	if [ -z "$pending" ] || [ "$wait_ticks" -ge "$max_ticks" ]; then
		break
	fi
	sleep 0.2
	wait_ticks=$(( wait_ticks + 1 ))
done
if [ -n "$pending" ]; then
	echo "WARN: AmneziaWG process(es) still exiting after ${AWG_ROLLBACK_WAIT_SEC}s (pid:starttime${pending}); they stay out of the worker check" >&2
fi

# 5. Assert zero non-AWG (gkos/WireGuard/Xray) worker disruption (HOST-12 / HOST-R3-03: PID + starttime)
GKOS_AFTER=$(count_links_all_netns gkos) || GKOS_AFTER="unknown"
NON_AWG_PID_AFTER=$(find_non_awg_worker_pids)
NON_AWG_SIG_AFTER=$(find_non_awg_worker_signatures)
if [ "$GKOS_BEFORE" != "$GKOS_AFTER" ]; then
	echo "WARN: gkos link count changed concurrently during rollback (${GKOS_BEFORE} -> ${GKOS_AFTER}); verifying worker PID+starttime" >&2
fi
if [ -n "$NON_AWG_SIG_BEFORE" ] && [ "$NON_AWG_SIG_BEFORE" != "$NON_AWG_SIG_AFTER" ]; then
	echo "FATAL: non-AWG worker process changed (${NON_AWG_SIG_BEFORE} -> ${NON_AWG_SIG_AFTER:-none}). Next step: check 'gkos-node status' and node container logs immediately." >&2
	exit 6
fi

# 6. Verify EVERY former amneziawg interface name has respawned as userspace 'tun' with 'gk:' alias (BUG-07)
tun_ticks=0
max_tun_ticks=$(( AWG_ROLLBACK_TUN_WAIT_SEC * 5 ))
missing_tuns=""
while :; do
	missing_tuns=""
	while IFS=$'\t' read -r ns_ref ifname; do
		[ -n "$ifname" ] || continue
		if ! check_tun_with_gk_alias "$ns_ref" "$ifname"; then
			missing_tuns="${missing_tuns:+${missing_tuns},}${ifname}"
		fi
	done <<EOF
$FORMER_LINKS
EOF
	if [ -z "$missing_tuns" ] || [ "$tun_ticks" -ge "$max_tun_ticks" ]; then
		break
	fi
	sleep 0.2
	tun_ticks=$(( tun_ticks + 1 ))
done

if [ -n "$missing_tuns" ]; then
	echo "RECONCILE_REQUIRED: amneziawg.ko is unloaded, but former interface(s) [${missing_tuns}] did not respawn as userspace tun (alias gk:*) within ${AWG_ROLLBACK_TUN_WAIT_SEC}s. Next step: trigger PasarGuard core reconcile/restart or inspect 'docker logs <node-container>'." >&2
	exit 7
fi

printf 'ROLLBACK_OK userspace=active amneziawg_ko=unloaded gkos_links=%s gkos_pid=%s\n' \
	"$GKOS_AFTER" "${NON_AWG_PID_AFTER:-none}"
