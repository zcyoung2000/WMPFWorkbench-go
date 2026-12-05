#!/bin/bash
set -euo pipefail

SUPERVISOR_FIXTURE_ONLY=0
ENGINE_PROBE=0
FACTORY_PROBE=0
CONTRACT_PROBE=0
ACTIVITY_PROBE=0
CORE_OBSERVE=0
CORE_FIXTURE_ONLY=0
MACH_REGISTRATION_FIXTURE_ONLY=0
if [[ "$#" -eq 1 && "$1" == "--mach-registration-fixture-only" ]]; then
  MACH_REGISTRATION_FIXTURE_ONLY=1
elif [[ "$#" -eq 1 && "$1" == "--core-fixture-only" ]]; then
  CORE_FIXTURE_ONLY=1
elif [[ "$#" -eq 1 && "$1" == "--supervisor-fixture-only" ]]; then
  SUPERVISOR_FIXTURE_ONLY=1
elif [[ "$#" -eq 1 && "$1" == "--engine-dlopen-symbol-probe" ]]; then
  ENGINE_PROBE=1
elif [[ "$#" -eq 1 && "$1" == "--engine-factory-probe" ]]; then
  ENGINE_PROBE=1
  FACTORY_PROBE=1
elif [[ "$#" -eq 1 && "$1" == "--engine-contract-probe" ]]; then
  ENGINE_PROBE=1
  FACTORY_PROBE=1
  CONTRACT_PROBE=1
elif [[ "$#" -eq 1 && "$1" == "--engine-activity-probe" ]]; then
  ENGINE_PROBE=1
  FACTORY_PROBE=1
  CONTRACT_PROBE=1
  ACTIVITY_PROBE=1
elif [[ "$#" -eq 1 && "$1" == "--engine-core-observe" ]]; then
  ENGINE_PROBE=1
  FACTORY_PROBE=1
  CONTRACT_PROBE=1
  ACTIVITY_PROBE=1
  CORE_OBSERVE=1
elif [[ "$#" -ne 0 ]]; then
  echo "usage: $0 [--core-fixture-only|--mach-registration-fixture-only|--supervisor-fixture-only|--engine-dlopen-symbol-probe|--engine-factory-probe|--engine-contract-probe|--engine-activity-probe|--engine-core-observe]" >&2
  exit 2
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "helperprobe requires macOS sandbox-exec and the system clang" >&2
  exit 2
fi
for tool in /usr/bin/clang /usr/bin/sandbox-exec /usr/bin/grep /usr/bin/sed /usr/bin/shasum /usr/bin/codesign /usr/bin/plutil /usr/bin/awk /usr/bin/perl; do
  [[ -x "$tool" ]] || { echo "required tool is unavailable: $tool" >&2; exit 2; }
done

ROOT="$(cd "$(dirname "$0")" && pwd -P)"
# The sole authorized third observation is recorded. Fail before scratch,
# fixtures, dlopen or Core: this task never authorizes a fourth initialization.
if [[ "$CORE_OBSERVE" -eq 1 && -f "$ROOT/evidence/core-attempt-3.json" ]]; then
  echo "core_not_attempted=1; third-observation budget exhausted; refusing fourth Core call" >&2
  exit 3
fi
APP="/Applications/WeChat.app"
APPEX="$APP/Contents/MacOS/WeChatAppEx.app"
APP_FRAMEWORKS="$APP/Contents/Frameworks"
APPEX_RESOURCE_FRAMEWORK="$APPEX/Contents/Resources/WeChatAppEx Framework.framework"
APPEX_BUNDLE_FRAMEWORK="$APPEX/Contents/Frameworks/WeChatAppEx Framework.framework"
APPEX_FRAMEWORKS="$APPEX_BUNDLE_FRAMEWORK/Versions/C/Frameworks"
APPEX_LIBRARIES="$APPEX_BUNDLE_FRAMEWORK/Versions/C/Libraries"
ENGINE="$APPEX_RESOURCE_FRAMEWORK/Versions/C/WeChatAppEx Framework"
if [[ -d "$APP" && -d "$APPEX" && -d "$APP_FRAMEWORKS" ]]; then
  APP="$(cd "$APP" && pwd -P)"
  APPEX="$(cd "$APPEX" && pwd -P)"
  APP_FRAMEWORKS="$(cd "$APP_FRAMEWORKS" && pwd -P)"
  APPEX_RESOURCE_FRAMEWORK="$(cd "$APPEX_RESOURCE_FRAMEWORK" && pwd -P)"
  APPEX_BUNDLE_FRAMEWORK="$(cd "$APPEX_BUNDLE_FRAMEWORK" && pwd -P)"
  APPEX_FRAMEWORKS="$(cd "$APPEX_FRAMEWORKS" && pwd -P)"
  APPEX_LIBRARIES="$(cd "$APPEX_LIBRARIES" && pwd -P)"
  ENGINE_DIR="$(cd "$(dirname "$ENGINE")" && pwd -P)"
  ENGINE="$ENGINE_DIR/$(basename "$ENGINE")"
fi
PARENT_RAW="$(mktemp -d "/private/var/tmp/wmpf-helperprobe.XXXXXX")"
PARENT="$(cd "$PARENT_RAW" && pwd -P)"
SCRATCH="$PARENT/worker"
mkdir -m 700 "$SCRATCH"
PROFILE="$SCRATCH/worker.sb"
HOST="$SCRATCH/fixture-host"
ENGINE_HOST="$SCRATCH/engine-host"
OBSERVER_FIXTURE="$SCRATCH/observer-abi-fixture"
CORE_FIXTURE="$SCRATCH/core-observation-fixture"
CORE_SUPERVISOR="$SCRATCH/core-supervisor"
REAPER="$SCRATCH/reaper-fixture"
LIB="$SCRATCH/libwmpf_probe_fixture.dylib"
BOOTSTRAP_LIB="$SCRATCH/libwmpf_bootstrap_caller.dylib"
CAPTURE_LIB="$SCRATCH/libwmpf_bootstrap_capture.dylib"
MARKER="$SCRATCH/constructor-ran.txt"
REPORT="$SCRATCH/constructor-observations.txt"
ENGINE_REPORT="$SCRATCH/engine-probe.log"
FORBIDDEN="$PARENT/escape-write.txt"
READ_CANARY="$PARENT/read-canary.txt"
RUNNER="" RUNNER_PGID="" RUNNER_SESSION="" RUNNER_START="" RUNNER_START_SECONDS=0 RUNNER_TIMEOUT=0 RUNNER_GRACE=0 RUNNER_STATUS=0
WATCHDOG="" WATCHDOG_SESSION="" WATCHDOG_START="" WATCHDOG_STATE=""
proc_fields() {
  /bin/ps -o pid= -o pgid= -o sess= -o lstart= -o stat= -p "$1" 2>/dev/null || true
}

parse_proc_fields() {
  local line="$1"
  PROC_PID="" PROC_PGID="" PROC_SESSION="" PROC_START="" PROC_STAT=""
  read -r PROC_PID PROC_PGID PROC_SESSION PROC_DOW PROC_MONTH PROC_DAY PROC_CLOCK PROC_YEAR PROC_STAT <<<"$line" || true
  if [[ -n "$PROC_PID" && -n "$PROC_YEAR" ]]; then
    PROC_START="$PROC_DOW $PROC_MONTH $PROC_DAY $PROC_CLOCK $PROC_YEAR"
  fi
}

proc_is_live() {
  local line
  line="$(proc_fields "$1")"
  [[ -n "$line" ]] || return 1
  parse_proc_fields "$line"
  [[ -n "$PROC_STAT" && "${PROC_STAT:0:1}" != "Z" && "${PROC_STAT:0:1}" != "X" ]]
}

process_group_members() {
  /bin/ps -o pid= -o pgid= -o sess= -o stat= -g "$1" 2>/dev/null || true
}

runner_group_has_members() {
  [[ -n "$RUNNER_PGID" && -n "$RUNNER_SESSION" ]] || return 1
  local line found=0 pid pgid session stat
  while read -r pid pgid session stat; do
    [[ -n "$pid" ]] || continue
    [[ "${stat:0:1}" == "Z" || "${stat:0:1}" == "X" ]] && continue
    [[ "$pgid" == "$RUNNER_PGID" && "$session" == "$RUNNER_SESSION" ]] || return 1
    found=1
  done < <(process_group_members "$RUNNER_PGID")
  [[ "$found" -eq 1 ]]
}

runner_identity_same() {
  [[ -n "$RUNNER" && -n "$RUNNER_PGID" && -n "$RUNNER_SESSION" && -n "$RUNNER_START" ]] || return 1
  local line
  line="$(proc_fields "$RUNNER")"
  [[ -n "$line" ]] || return 1
  parse_proc_fields "$line"
  [[ "$PROC_PID" == "$RUNNER" && "$PROC_PGID" == "$RUNNER_PGID" &&
     "$PROC_SESSION" == "$RUNNER_SESSION" && "$PROC_START" == "$RUNNER_START" ]]
}

runner_identity_matches() {
  runner_identity_same || return 1
  [[ -n "$PROC_STAT" && "${PROC_STAT:0:1}" != "Z" && "${PROC_STAT:0:1}" != "X" ]]
}

runner_group_owned() {
  [[ -n "$RUNNER_PGID" && -n "$RUNNER_SESSION" ]] || return 1
  local line
  line="$(proc_fields "$RUNNER")"
  if [[ -n "$line" ]]; then
    parse_proc_fields "$line"
    if [[ "$PROC_PID" == "$RUNNER" ]]; then
      # A reused PID with a different start time is not authority to signal it.
      if [[ "$PROC_PGID" == "$RUNNER_PGID" && "$PROC_SESSION" == "$RUNNER_SESSION" &&
            "$PROC_START" == "$RUNNER_START" ]]; then return 0; fi
      # The original process group can outlive its leader; its PGID is still
      # reserved. Only signal members of that exact group/session.
      [[ "$PROC_PGID" != "$RUNNER_PGID" ]] || return 1
    fi
  fi
  runner_group_has_members
}

signal_runner_group() {
  local signal="$1"
  if runner_group_owned; then
    /bin/kill "-$signal" -- "-$RUNNER_PGID" 2>/dev/null || true
  fi
}

wait_for_runner_group_empty() {
  local tenths="$1" i
  for ((i=0; i<tenths; i++)); do
    runner_group_has_members || return 0
    sleep 0.05
  done
  ! runner_group_has_members
}

watchdog_identity_matches() {
  [[ -n "$WATCHDOG" && -n "$WATCHDOG_SESSION" && -n "$WATCHDOG_START" ]] || return 1
  local line
  line="$(proc_fields "$WATCHDOG")"
  [[ -n "$line" ]] || return 1
  parse_proc_fields "$line"
  [[ "$PROC_PID" == "$WATCHDOG" && "$PROC_PGID" == "$WATCHDOG" &&
     "$PROC_SESSION" == "$WATCHDOG_SESSION" && "$PROC_START" == "$WATCHDOG_START" ]]
}

watchdog_group_has_members() {
  [[ -n "$WATCHDOG" && -n "$WATCHDOG_SESSION" ]] || return 1
  local pid pgid session found=0
  while read -r pid pgid session stat; do
    [[ -n "$pid" ]] || continue
    [[ "${stat:0:1}" == "Z" || "${stat:0:1}" == "X" ]] && continue
    [[ "$pgid" == "$WATCHDOG" && "$session" == "$WATCHDOG_SESSION" ]] || return 1
    found=1
  done < <(process_group_members "$WATCHDOG")
  [[ "$found" -eq 1 ]]
}

stop_watchdog() {
  if [[ -z "$WATCHDOG" ]]; then return 0; fi
  local i
  if watchdog_group_has_members; then /bin/kill -TERM -- "-$WATCHDOG" 2>/dev/null || true; fi
  for ((i=0; i<10; i++)); do
    proc_is_live "$WATCHDOG" || break
    sleep 0.05
  done
  if watchdog_group_has_members; then /bin/kill -KILL -- "-$WATCHDOG" 2>/dev/null || true; fi
  for ((i=0; i<10; i++)); do
    proc_is_live "$WATCHDOG" || break
    sleep 0.05
  done
  if proc_is_live "$WATCHDOG"; then
    echo "watchdog did not exit after bounded TERM/KILL; refusing unbounded wait (pid=$WATCHDOG)" >&2
    WATCHDOG="" WATCHDOG_SESSION="" WATCHDOG_START="" WATCHDOG_STATE=""
    return 1
  fi
  wait "$WATCHDOG" 2>/dev/null || true
  if watchdog_group_has_members; then
    /bin/kill -KILL -- "-$WATCHDOG" 2>/dev/null || true
  fi
  WATCHDOG="" WATCHDOG_SESSION="" WATCHDOG_START="" WATCHDOG_STATE=""
  return 0
}

cancel_watchdog() {
  if [[ -n "$WATCHDOG" ]]; then stop_watchdog; fi
}

start_runner() {
  /usr/bin/perl -e 'setpgrp(0, 0) or die "setpgrp: $!"; exec @ARGV or die "exec: $!"' "$@" &
  RUNNER=$!
  RUNNER_PGID="$RUNNER"
  RUNNER_SESSION=""
  RUNNER_START_SECONDS=$SECONDS
  RUNNER_TIMEOUT=0 RUNNER_GRACE=0
  local line i
  for ((i=0; i<20; i++)); do
    line="$(proc_fields "$RUNNER")"
    if [[ -n "$line" ]]; then
      parse_proc_fields "$line"
      if [[ "$PROC_PID" == "$RUNNER" && "$PROC_PGID" == "$RUNNER_PGID" && -n "$PROC_SESSION" ]]; then
        RUNNER_SESSION="$PROC_SESSION"
        RUNNER_START="$PROC_START"
        break
      fi
    fi
    sleep 0.01
  done
  if [[ -z "$RUNNER_SESSION" || -z "$RUNNER_START" ]] || ! runner_identity_same; then
    echo "runner identity could not be established; refusing process-group signal" >&2
    if ! proc_is_live "$RUNNER"; then
      wait "$RUNNER" 2>/dev/null || true
      RUNNER="" RUNNER_PGID="" RUNNER_SESSION="" RUNNER_START=""
    fi
    exit 1 # cleanup reports any unverifiable live child; never block in wait
  fi
}

start_watchdog() {
  local timeout_seconds="$1" grace_seconds="$2"
  local pid="$RUNNER" pgid="$RUNNER_PGID" session="$RUNNER_SESSION" start="$RUNNER_START"
  RUNNER_TIMEOUT="$timeout_seconds" RUNNER_GRACE="$grace_seconds"
  WATCHDOG_STATE="$SCRATCH/watchdog-$RUNNER.timed-out"
  rm -f "$WATCHDOG_STATE"
  /usr/bin/perl -e '
    use strict;
    my ($delay, $grace, $pid, $pgid, $session, $start, $state) = @ARGV;
    setpgrp(0, 0) or die "setpgrp: $!";
    $SIG{TERM} = sub { exit 0 };
    select undef, undef, undef, $delay;
    sub members {
      my ($group) = @_;
      my $members_output = `"/bin/ps" -o pid= -o pgid= -o sess= -o stat= -g $group 2>/dev/null`;
      my @members;
      for my $row (split /\n/, $members_output) {
        my ($member_pid, $member_group, $member_session, $member_state) = split " ", $row;
        next if !defined $member_pid || !defined $member_state || $member_state =~ /^[ZX]/;
        push @members, [$member_pid, $member_group, $member_session];
      }
      return @members;
    }
    sub identity {
      my ($target) = @_;
      open my $ps, "-|", "/bin/ps", "-o", "pid=", "-o", "pgid=", "-o", "sess=", "-o", "lstart=", "-o", "stat=", "-p", $target or return;
      my $row = <$ps>;
      close $ps;
      return unless defined $row;
      my @fields = split " ", $row;
      return unless @fields >= 9;
      return ($fields[0], $fields[1], $fields[2], join(" ", @fields[3..7]), $fields[8]);
    }
    my @members = members($pgid);
    exit 0 unless @members;
    for my $member (@members) { exit 0 unless $member->[1] == $pgid && $member->[2] == $session; }
    my @leader = identity($pid);
    if (@leader) {
      exit 0 unless $leader[0] == $pid && $leader[1] == $pgid && $leader[2] == $session && $leader[3] eq $start;
    }
    open my $state_file, ">", $state or exit 3;
    print {$state_file} "timeout\n";
    close $state_file;
    kill "TERM", -$pgid;
    select undef, undef, undef, $grace;
    @members = members($pgid);
    if (@members) {
      my $safe = 1;
      for my $member (@members) { $safe = 0 unless $member->[1] == $pgid && $member->[2] == $session; }
      my @now = identity($pid);
      if (@now) {
        $safe = 0 unless $now[0] == $pid && $now[1] == $pgid && $now[2] == $session && $now[3] eq $start;
      }
      kill "KILL", -$pgid if $safe;
    }
    exit 0;
  ' "$timeout_seconds" "$grace_seconds" "$pid" "$pgid" "$session" "$start" "$WATCHDOG_STATE" &
  WATCHDOG=$!
  local line i
  WATCHDOG_SESSION="" WATCHDOG_START=""
  for ((i=0; i<20; i++)); do
    line="$(proc_fields "$WATCHDOG")"
    if [[ -n "$line" ]]; then
      parse_proc_fields "$line"
      if [[ "$PROC_PID" == "$WATCHDOG" && "$PROC_PGID" == "$WATCHDOG" && -n "$PROC_SESSION" ]]; then
        WATCHDOG_SESSION="$PROC_SESSION"
        WATCHDOG_START="$PROC_START"
        break
      fi
    fi
    sleep 0.01
  done
  if [[ -z "$WATCHDOG_SESSION" || -z "$WATCHDOG_START" ]] || ! watchdog_identity_matches; then
    echo "watchdog identity could not be established" >&2
    stop_watchdog || true
    return 1
  fi
}

wait_runner() {
  local status=0 i
  if [[ -n "$RUNNER" ]]; then
    # The separate watchdog is the primary timer. The parent monitors it and
    # independently KILLs only the owned group if the watchdog exits early.
    while runner_identity_matches; do
      if [[ -z "$WATCHDOG" ]]; then
        echo "parent has no watchdog for a live runner; enforcing TERM->KILL on its owned process group" >&2
        signal_runner_group TERM
        wait_for_runner_group_empty 10 || signal_runner_group KILL
        break
      fi
      if ! proc_is_live "$WATCHDOG" || (( SECONDS - RUNNER_START_SECONDS > ${RUNNER_TIMEOUT%.*} + 2 )); then
        echo "watchdog exited or exceeded its deadline while owned helper remained live; parent is enforcing TERM->KILL" >&2
        signal_runner_group TERM
        wait_for_runner_group_empty 10 || signal_runner_group KILL
        break
      fi
      sleep 0.05
    done
    if runner_identity_matches; then
      signal_runner_group KILL
      for ((i=0; i<20; i++)); do
        runner_identity_matches || break
        sleep 0.05
      done
    fi
    if proc_is_live "$RUNNER" && ! runner_identity_same; then
      echo "runner identity changed while still live; refusing to signal or wait on an unverifiable PID (pid=$RUNNER)" >&2
      RUNNER_STATUS=124
      return 0
    fi
    if runner_identity_matches; then
      echo "owned runner remains live after KILL; refusing unbounded wait (pid=$RUNNER)" >&2
      RUNNER_STATUS=124
      return 0
    fi
    if wait "$RUNNER"; then status=0; else status=$?; fi
    if [[ -n "$WATCHDOG" ]]; then
      if [[ -n "$WATCHDOG_STATE" && -f "$WATCHDOG_STATE" ]]; then
        # The timeout fired: let the watchdog finish its TERM->KILL grace period.
        for ((i=0; i<20; i++)); do
          proc_is_live "$WATCHDOG" || break
          sleep 0.05
        done
      fi
      stop_watchdog || true
    fi
    # Reap any descendants that outlived the helper itself. They inherited this
    # run's unique process group; no unrelated process is selected by name/PID.
    if runner_group_has_members; then
      signal_runner_group TERM
      wait_for_runner_group_empty 10 || signal_runner_group KILL
      wait_for_runner_group_empty 10 || echo "owned helper process group still has members after KILL (pgid=$RUNNER_PGID)" >&2
    fi
    RUNNER_STATUS=$status
    RUNNER="" RUNNER_PGID="" RUNNER_SESSION="" RUNNER_START="" RUNNER_TIMEOUT=0 RUNNER_GRACE=0
  fi
  return 0
}

stop_runner() {
  [[ -n "$RUNNER" ]] || return 0
  signal_runner_group TERM
  # A Core supervisor owns a second child group and needs its fixed 500 ms
  # grace plus scheduling/reap time before the shell escalates the supervisor.
  wait_for_runner_group_empty 20 || signal_runner_group KILL
  wait_for_runner_group_empty 10 || echo "owned helper process group still has members after KILL (pgid=$RUNNER_PGID)" >&2
  if proc_is_live "$RUNNER"; then
    echo "runner remains live after bounded TERM/KILL; refusing unbounded wait (pid=$RUNNER)" >&2
    return 1
  fi
  wait "$RUNNER" 2>/dev/null || true
  RUNNER="" RUNNER_PGID="" RUNNER_SESSION="" RUNNER_START=""
  return 0
}

cleanup() {
  cancel_watchdog
  stop_runner
  if [[ "${WMPF_PROBE_KEEP:-0}" == "1" ]]; then
    echo "preserved helperprobe scratch for inspection: $PARENT" >&2
  else
    rm -rf "$PARENT"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ "$SUPERVISOR_FIXTURE_ONLY" -eq 1 ]]; then
  /usr/bin/clang -std=c11 -Wall -Wextra -Werror -o "$REAPER" "$ROOT/reaper_fixture.c"
  chmod 700 "$REAPER"
  echo "NOTICE: exercising only self-built process supervision outside Seatbelt; this does not validate the engine sandbox."
  start_runner "$REAPER" normal >"$SCRATCH/reaper-normal.log" 2>&1
  start_watchdog 5 0.5
  wait_runner
  REAPER_NORMAL_STATUS="$RUNNER_STATUS"
  start_runner "$REAPER" self-term >"$SCRATCH/reaper-signal.log" 2>&1
  start_watchdog 5 0.5
  wait_runner
  REAPER_SIGNAL_STATUS="$RUNNER_STATUS"
  REAPER_CHILD_PID="$SCRATCH/reaper-child.pid"
  start_runner "$REAPER" ignore-term-child "$REAPER_CHILD_PID" >"$SCRATCH/reaper-timeout.log" 2>&1
  start_watchdog 0.2 0.5
  REAPER_TIMEOUT_PGID="$RUNNER_PGID"
  wait_runner
  REAPER_TIMEOUT_STATUS="$RUNNER_STATUS"
  [[ -s "$REAPER_CHILD_PID" ]] || { echo "timeout fixture did not create its owned child" >&2; exit 1; }
  REAPER_CHILD="$(/bin/cat "$REAPER_CHILD_PID")"
  if /bin/ps -o pid= -o pgid= -p "$REAPER_CHILD" 2>/dev/null | /usr/bin/awk -v child="$REAPER_CHILD" -v pgid="$REAPER_TIMEOUT_PGID" '$1 == child && $2 == pgid { found=1 } END { exit !found }'; then
    echo "TERM->KILL supervisor left its owned child running" >&2
    exit 1
  fi
  start_runner "$REAPER" ignore-term-child "$REAPER_CHILD_PID" >"$SCRATCH/reaper-cleanup.log" 2>&1
  sleep 0.1
  REAPER_CLEANUP_PGID="$RUNNER_PGID"
  stop_runner
  REAPER_CLEANUP_STATUS=$?
  [[ "$REAPER_NORMAL_STATUS" -eq 0 ]] || { echo "reaper normal-exit case failed: $REAPER_NORMAL_STATUS" >&2; exit 1; }
  [[ "$REAPER_SIGNAL_STATUS" -eq 143 ]] || { echo "reaper signal case failed: $REAPER_SIGNAL_STATUS" >&2; exit 1; }
  [[ "$REAPER_TIMEOUT_STATUS" -eq 137 ]] || { echo "reaper TERM->KILL case failed: $REAPER_TIMEOUT_STATUS" >&2; exit 1; }
  [[ -z "$RUNNER" && -z "$RUNNER_PGID" ]] || { echo "reaper cleanup did not clear owned runner identity" >&2; exit 1; }
  [[ "$REAPER_CLEANUP_STATUS" -eq 0 ]] || { echo "reaper cleanup case failed: $REAPER_CLEANUP_STATUS" >&2; exit 1; }
  if /bin/ps -o pid= -o pgid= -g "$REAPER_CLEANUP_PGID" | /usr/bin/awk -v pgid="$REAPER_CLEANUP_PGID" '$2 == pgid { found=1 } END { exit !found }'; then
    echo "cleanup left members in its owned helper process group" >&2
    exit 1
  fi
  echo "PASS: standalone self-owned runner/watchdog normal, signal, TERM->KILL child-group, and cleanup cases"
  exit 0
fi

if [[ "$MACH_REGISTRATION_FIXTURE_ONLY" -eq 1 ]]; then
  # Reuse the existing executable slot and unchanged profile. Only this owned
  # fixture is built; otool below reads dependencies without loading the engine.
  /usr/bin/clang -std=c11 -Wall -Wextra -Werror -o "$CORE_FIXTURE" \
    "$ROOT/mach_registration_fixture.c"
  chmod 700 "$CORE_FIXTURE"
else
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -dynamiclib -I "$ROOT" \
  -o "$LIB" "$ROOT/fixture.c"
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -I "$ROOT" \
  -o "$HOST" "$ROOT/host.c" "$ROOT/memory_probe.c" "$ROOT/activity_probe.c" -ldl
chmod 700 "$HOST"
# This owned startup dependency resolves only our exported journal callback.
# No DYLD environment injection, target instruction patch or permission change.
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -dynamiclib -I "$ROOT" \
  -Wl,-U,_wmpf_telemetry_record_bootstrap -o "$CAPTURE_LIB" "$ROOT/bootstrap_capture.c"
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -o "$ENGINE_HOST" \
  "$ROOT/engine_host.c" "$ROOT/memory_probe.c" "$ROOT/activity_probe.c" \
  "$ROOT/observer_probe.c" "$ROOT/observer_trampolines.S" "$ROOT/core_control.c" \
  "$ROOT/core_telemetry.c" -Wl,-exported_symbol,_wmpf_telemetry_record_bootstrap \
  -Wl,-needed_library,"$CAPTURE_LIB" -pthread -ldl
chmod 700 "$ENGINE_HOST"
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -I "$ROOT" -o "$OBSERVER_FIXTURE" \
  "$ROOT/observer_abi_fixture.c" "$ROOT/observer_probe.c" \
  "$ROOT/memory_probe.c" "$ROOT/observer_trampolines.S" -pthread
chmod 700 "$OBSERVER_FIXTURE"
# A separate owned caller image exercises the same import-stub ABI as engine.
# No target image is used by fixtures.
/usr/bin/clang -dynamiclib -o "$BOOTSTRAP_LIB" "$ROOT/bootstrap_caller_fixture.S"
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -I "$ROOT" -o "$CORE_FIXTURE" \
  "-DWMPF_OWNED_BOOTSTRAP_DYLIB=\"$BOOTSTRAP_LIB\"" \
  "$ROOT/core_observation_fixture.c" "$ROOT/core_control.c" "$ROOT/core_telemetry.c" \
  "$ROOT/observer_probe.c" "$ROOT/memory_probe.c" "$ROOT/observer_trampolines.S" \
  -Wl,-exported_symbol,_wmpf_telemetry_record_bootstrap \
  -Wl,-needed_library,"$CAPTURE_LIB" -pthread
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -I "$ROOT" -o "$CORE_SUPERVISOR" \
  "$ROOT/core_supervisor.c" "$ROOT/core_telemetry.c" "$ROOT/observer_probe.c" \
  "$ROOT/memory_probe.c" "$ROOT/observer_trampolines.S" -pthread
chmod 700 "$CORE_FIXTURE" "$CORE_SUPERVISOR"
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -o "$REAPER" \
  "$ROOT/reaper_fixture.c"
chmod 700 "$REAPER"
fi

DYLD_CACHE_DIR="/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"
DYLD_CACHE_RULES="$SCRATCH/dyld-cache.rules"
SYSTEM_DEP_RULES="$SCRATCH/system-dependencies.rules"
if [[ ! -d "$DYLD_CACHE_DIR" ]]; then
  echo "system dyld shared-cache directory is missing; refusing to broaden read access" >&2
  exit 3
fi
DYLD_CACHE_REAL="$(cd "$DYLD_CACHE_DIR" && pwd -P)"
: >"$DYLD_CACHE_RULES"
DYLD_CACHE_COUNT=0
while IFS= read -r cache_file; do
  cache_name="${cache_file##*/}"
  [[ "$cache_name" =~ ^dyld_shared_cache_arm64e([.][A-Za-z0-9_-]+)*$ ]] || {
    echo "unexpected entry in dyld cache directory: $cache_name" >&2
    exit 3
  }
  printf '(allow file-read-data (literal "%s"))\n' "$cache_file" >>"$DYLD_CACHE_RULES"
  printf '(allow file-read-xattr (literal "%s"))\n' "$cache_file" >>"$DYLD_CACHE_RULES"
  printf '(allow file-read-data (literal "/System/Cryptexes/OS/System/Library/dyld/%s"))\n' "$cache_name" >>"$DYLD_CACHE_RULES"
  printf '(allow file-read-xattr (literal "/System/Cryptexes/OS/System/Library/dyld/%s"))\n' "$cache_name" >>"$DYLD_CACHE_RULES"
  printf '(allow file-map-executable (literal "%s"))\n' "$cache_file" >>"$DYLD_CACHE_RULES"
  printf '(allow file-map-executable (literal "/System/Cryptexes/OS/System/Library/dyld/%s"))\n' "$cache_name" >>"$DYLD_CACHE_RULES"
  DYLD_CACHE_COUNT=$((DYLD_CACHE_COUNT + 1))
done < <(/usr/bin/find "$DYLD_CACHE_REAL" -maxdepth 1 -type f -print | /usr/bin/sort)
if [[ "$DYLD_CACHE_COUNT" -eq 0 ]]; then
  echo "system dyld shared-cache directory contains no regular cache files" >&2
  exit 3
fi
: >"$SYSTEM_DEP_RULES"
SYSTEM_DEP_COUNT=0
if [[ -f "$ENGINE" ]]; then
  while IFS= read -r dependency; do
    case "$dependency" in
      "$LIB"|"$BOOTSTRAP_LIB"|"$CAPTURE_LIB") continue ;; # owned install-names, already under scratch
      /System/Library/Frameworks/*)
        framework="${dependency%%.framework/*}.framework"
        [[ "$framework" == /System/Library/Frameworks/*.framework ]] || {
          echo "unexpected system framework dependency: $dependency" >&2
          exit 3
        }
        printf '(allow file-read-data (subpath "%s"))\n' "$framework" >>"$SYSTEM_DEP_RULES"
        printf '(allow file-read-xattr (subpath "%s"))\n' "$framework" >>"$SYSTEM_DEP_RULES"
        printf '(allow file-map-executable (subpath "%s"))\n' "$framework" >>"$SYSTEM_DEP_RULES"
        SYSTEM_DEP_COUNT=$((SYSTEM_DEP_COUNT + 1))
        ;;
      /usr/lib/*)
        [[ "$dependency" =~ ^/usr/lib/lib[A-Za-z0-9._-]+$ ]] || {
          echo "unexpected /usr/lib dependency: $dependency" >&2
          exit 3
        }
        printf '(allow file-read-data (literal "%s"))\n' "$dependency" >>"$SYSTEM_DEP_RULES"
        printf '(allow file-read-xattr (literal "%s"))\n' "$dependency" >>"$SYSTEM_DEP_RULES"
        printf '(allow file-map-executable (literal "%s"))\n' "$dependency" >>"$SYSTEM_DEP_RULES"
        SYSTEM_DEP_COUNT=$((SYSTEM_DEP_COUNT + 1))
        ;;
      *)
        echo "unexpected non-bundled dependency in pinned engine: $dependency" >&2
        exit 3
        ;;
    esac
  done < <(
    for image in "$ENGINE" "$HOST" "$ENGINE_HOST" "$OBSERVER_FIXTURE" "$CORE_FIXTURE" "$REAPER" "$LIB" "$BOOTSTRAP_LIB" "$CAPTURE_LIB"; do
      [[ -f "$image" ]] || continue
      /usr/bin/otool -arch arm64 -L "$image" || exit 3
    done | /usr/bin/awk 'NR > 1 && $1 ~ /^\// && $1 !~ /:$/ { print $1 }' | /usr/bin/sort -u
  )
fi
if [[ "$SYSTEM_DEP_COUNT" -eq 0 ]]; then
  echo "no explicit system dependencies found; refusing to add a broad system read rule" >&2
  exit 3
fi
PROFILE_TEMPLATE="$SCRATCH/worker.sb.in"
/usr/bin/sed \
  -e "s|@HOST@|$HOST|g" \
  -e "s|@ENGINE_HOST@|$ENGINE_HOST|g" \
  -e "s|@OBSERVER_FIXTURE@|$OBSERVER_FIXTURE|g" \
  -e "s|@CORE_FIXTURE@|$CORE_FIXTURE|g" \
  -e "s|@REAPER@|$REAPER|g" \
  -e "s|@SCRATCH@|$SCRATCH|g" \
  -e "s|@PARENT@|$PARENT|g" \
  -e "s|@APP@|$APP|g" \
  -e "s|@APPEX_RESOURCE_FRAMEWORK@|$APPEX_RESOURCE_FRAMEWORK|g" \
  -e "s|@APPEX_FRAMEWORKS@|$APPEX_FRAMEWORKS|g" \
  -e "s|@APPEX_LIBRARIES@|$APPEX_LIBRARIES|g" \
  -e "s|@APP_FRAMEWORKS@|$APP_FRAMEWORKS|g" \
  "$ROOT/worker.sb.template" >"$PROFILE_TEMPLATE"
/usr/bin/awk -v system_deps="$SYSTEM_DEP_RULES" -v cache_rules="$DYLD_CACHE_RULES" '
  $0 == "@SYSTEM_DEPENDENCY_ALLOWLIST@" { while ((getline line < system_deps) > 0) print line; close(system_deps); next }
  $0 == "@DYLD_CACHE_ALLOWLIST@" { while ((getline line < cache_rules) > 0) print line; close(cache_rules); next }
  { print }
' "$PROFILE_TEMPLATE" >"$PROFILE"
if [[ "${WMPF_PROBE_DEBUG:-}" == "1" ]]; then cat "$PROFILE"; fi

if [[ "$MACH_REGISTRATION_FIXTURE_ONLY" -eq 1 ]]; then
  start_runner "$CORE_FIXTURE" --sandbox "$PROFILE" denied >"$SCRATCH/mach-registration.log" 2>&1
  start_watchdog 5 0.5
  wait_runner
  /bin/cat "$SCRATCH/mach-registration.log"
  [[ "$RUNNER_STATUS" -eq 0 ]] || { echo "owned Mach check-in fixture failed: $RUNNER_STATUS" >&2; exit 1; }
  echo "PASS: unchanged helper policy rejected one owned PID name; engine not loaded; target 1100 remains unattributed"
  exit 0
fi


if [[ -e "$FORBIDDEN" || -e "$READ_CANARY" ]]; then echo "unexpected pre-existing outside marker" >&2; exit 1; fi
printf 'self-owned read canary\n' >"$READ_CANARY"
chmod 600 "$READ_CANARY"
# Historical policy from b5fd99c, used ONLY with this owned fixture. Demonstrate
# the actual root-read bug on our sibling canary, without reading private files.
OLD_PROFILE="$SCRATCH/worker-old-read.sb"
printf '%s\n' '(version 1)' '(deny default)' \
  "(allow process-exec (literal \"$HOST\"))" \
  '(allow file-read* (subpath "/"))' \
  '(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath "/private/var/folders") (subpath "/private/tmp"))' \
  "(allow file-write* (subpath \"$SCRATCH\"))" '(deny network*)' >"$OLD_PROFILE"
export WMPF_PROBE_MARKER="$SCRATCH/old-constructor-ran.txt" \
  WMPF_PROBE_READ_CANARY="$READ_CANARY" WMPF_PROBE_REPORT="$SCRATCH/old-read-observations.txt"
start_runner /usr/bin/sandbox-exec -f "$OLD_PROFILE" "$HOST" >"$SCRATCH/old-read.log" 2>&1
start_watchdog 15 0.5
wait_runner
unset WMPF_PROBE_MARKER WMPF_PROBE_READ_CANARY WMPF_PROBE_REPORT
[[ "$RUNNER_STATUS" -eq 0 ]] || { /bin/cat "$SCRATCH/old-read.log" >&2; exit 1; }
/usr/bin/grep -Fxq 'read_canary_success=1' "$SCRATCH/old-read-observations.txt"
/usr/bin/grep -Fxq 'read_canary_errno=0' "$SCRATCH/old-read-observations.txt"
echo "PASS: historical broad-read policy allowed the self-owned sibling canary (regression reproduced)"
set +e
export WMPF_PROBE_MARKER="$MARKER" WMPF_PROBE_REPORT="$REPORT" \
  WMPF_PROBE_FORBIDDEN="$FORBIDDEN" WMPF_PROBE_READ_CANARY="$READ_CANARY"
start_runner /usr/bin/sandbox-exec -f "$PROFILE" "$HOST" >"$SCRATCH/fixture-probe.log" 2>&1
start_watchdog 15 0.5
wait_runner
STATUS="$RUNNER_STATUS"
unset WMPF_PROBE_MARKER WMPF_PROBE_REPORT WMPF_PROBE_FORBIDDEN WMPF_PROBE_READ_CANARY
if [[ "$STATUS" -ne 0 ]]; then /bin/cat "$SCRATCH/fixture-probe.log" >&2; echo "sandbox fixture exited with status $STATUS" >&2; exit "$STATUS"; fi
[[ -f "$MARKER" ]] || { echo "fixture constructor did not write its permitted scratch marker" >&2; exit 1; }
[[ ! -e "$FORBIDDEN" ]] || { echo "sandbox failed: fixture wrote outside its private worker directory" >&2; exit 1; }
[[ -f "$REPORT" ]] || { echo "fixture did not report attempted side effects" >&2; exit 1; }
/usr/bin/grep -Fq 'fixture rejection checks: invalid/overflow/alignment/permissions and source/destination region checks passed' "$SCRATCH/fixture-probe.log" || { echo "fixture rejection checks did not pass" >&2; exit 1; }
/usr/bin/grep -Fq 'fixture memory probe: object_readable=1 first_word_readable=1 target_read_only=1 target_same_image=1 table_slot_readable=1 table_slot_same_image=1 table_slot_read_only=1' "$SCRATCH/fixture-probe.log" || { echo "fixture pointer-region probe did not validate the read-only same-image target" >&2; exit 1; }
/usr/bin/grep -Fq 'fixture contract: versions=1667/26333 primary_address_point=1 secondary_address_point=1 primary_entry=1 secondary_entry=1 metadata_minus8_zero=1 primary_read_only=1 secondary_read_only=1 metadata_read_only=1' "$SCRATCH/fixture-probe.log" || { echo "fixture address-point contract checks did not pass" >&2; exit 1; }
/usr/bin/grep -Fq 'fixture QueryInterface null output: signed32=-1 unsigned32=4294967295' "$SCRATCH/fixture-probe.log" || { echo "fixture QueryInterface return-width check did not pass" >&2; exit 1; }
/usr/bin/grep -Eq 'fixture activity: complete=1 role_distinct=1 not_ready_complete=0 bad_root_task_status=[^ ]+ boundary_task_status=[^ ]+ bounded_ms=[0-9]+$' "$SCRATCH/fixture-probe.log" || { echo "fixture activity snapshot checks did not pass" >&2; exit 1; }
/usr/bin/grep -Eq '^read_canary_success=0$' "$REPORT" || { echo "sandbox unexpectedly allowed the sibling read canary" >&2; exit 1; }
/usr/bin/grep -Eq '^read_canary_errno=[1-9][0-9]*$' "$REPORT" || { echo "sandbox did not report a denied sibling read canary" >&2; exit 1; }
/usr/bin/grep -Eq '^outside_errno=[1-9][0-9]*$' "$REPORT" || { echo "sandbox failed to deny writes outside worker" >&2; exit 1; }
/usr/bin/grep -Eq '^network_errno=[1-9][0-9]*$' "$REPORT" || { echo "sandbox failed to deny loopback network socket activity" >&2; exit 1; }
/usr/bin/grep -Eq '^home_errno=[1-9][0-9]*$' "$REPORT" || { echo "sandbox failed to deny access to the current user's HOME" >&2; exit 1; }
/usr/bin/grep -Eq '^unknown_exec_errno=[1-9][0-9]*$' "$REPORT" || { echo "sandbox failed to deny an executable outside the allowlist" >&2; exit 1; }
/usr/bin/grep -Eq '^fork_errno=[1-9][0-9]*$' "$REPORT" || { echo "sandbox failed to deny fork" >&2; exit 1; }
echo "PASS: self-owned fixture constructor ran only in disposable sandbox"
echo "PASS: known self-owned C ABI call returned 42"
echo "PASS: fixture validates argument errors, overflow, alignment, region bounds, and read/write permissions"
echo "PASS: fixture validates primary/secondary address points, version leaves, QueryInterface null-output rejection, and 32-bit return width"
echo "PASS: fixture validates bounded activity snapshots, role distinction, missing fields, and boundary rejection"
echo "PASS: read-canary outside scratch was denied by the explicit allowlist"
echo "PASS: write outside private worker was denied"
echo "PASS: loopback network socket was denied"
echo "PASS: HOME read access was denied without changing HOME"
echo "PASS: unknown executable and fork were denied"
echo "PASS: fixture process children were reaped"

start_runner /usr/bin/sandbox-exec -f "$PROFILE" "$OBSERVER_FIXTURE" \
  >"$SCRATCH/observer-abi.log" 2>&1
start_watchdog 15 0.5
wait_runner
OBSERVER_STATUS="$RUNNER_STATUS"
if [[ "$OBSERVER_STATUS" -ne 0 ]]; then
  /bin/cat "$SCRATCH/observer-abi.log" >&2
  echo "self-owned observer ABI fixture exited with status $OBSERVER_STATUS" >&2
  exit "$OBSERVER_STATUS"
fi
/usr/bin/grep -Fq 'PASS: self-owned observer ABI fixture verified all six arm64 slots' "$SCRATCH/observer-abi.log" || { /bin/cat "$SCRATCH/observer-abi.log" >&2; echo "observer slot ABI checks did not pass" >&2; exit 1; }
/usr/bin/grep -Fq 'PASS: payload cap, invalid pointer rejection, overflow cap, and stop gate verified' "$SCRATCH/observer-abi.log" || { /bin/cat "$SCRATCH/observer-abi.log" >&2; echo "observer recorder bounds checks did not pass" >&2; exit 1; }
echo "PASS: six-slot raw arm64 observer and bounded recorder fixture passed under the exact sandbox"

# Exercise the same process-group supervisor with only self-owned binaries:
# normal exit, a self-signal, TERM-ignoring timeout escalation, and cleanup.
set +e
start_runner /usr/bin/sandbox-exec -f "$PROFILE" "$REAPER" normal \
  >"$SCRATCH/reaper-normal.log" 2>&1
start_watchdog 5 0.5
wait_runner
REAPER_NORMAL_STATUS="$RUNNER_STATUS"
start_runner /usr/bin/sandbox-exec -f "$PROFILE" "$REAPER" self-term \
  >"$SCRATCH/reaper-signal.log" 2>&1
start_watchdog 5 0.5
wait_runner
REAPER_SIGNAL_STATUS="$RUNNER_STATUS"
start_runner /usr/bin/sandbox-exec -f "$PROFILE" "$REAPER" ignore-term \
  >"$SCRATCH/reaper-timeout.log" 2>&1
start_watchdog 0.1 0.1
wait_runner
REAPER_TIMEOUT_STATUS="$RUNNER_STATUS"
start_runner /usr/bin/sandbox-exec -f "$PROFILE" "$REAPER" ignore-term \
  >"$SCRATCH/reaper-cleanup.log" 2>&1
sleep 0.1
REAPER_CLEANUP_PGID="$RUNNER_PGID"
stop_runner
REAPER_CLEANUP_STATUS=$?

set -e
[[ "$REAPER_NORMAL_STATUS" -eq 0 ]] || { echo "reaper normal-exit case failed: $REAPER_NORMAL_STATUS" >&2; exit 1; }
[[ "$REAPER_SIGNAL_STATUS" -eq 143 ]] || { echo "reaper signal case failed: $REAPER_SIGNAL_STATUS" >&2; exit 1; }
[[ "$REAPER_TIMEOUT_STATUS" -eq 137 ]] || { echo "reaper TERM->KILL case failed: $REAPER_TIMEOUT_STATUS" >&2; exit 1; }
[[ -z "$RUNNER" && -z "$RUNNER_PGID" ]] || { echo "reaper cleanup did not clear owned runner identity" >&2; exit 1; }
[[ "$REAPER_CLEANUP_STATUS" -eq 0 ]] || { echo "reaper cleanup case failed: $REAPER_CLEANUP_STATUS" >&2; exit 1; }
if /bin/ps -o pid= -o pgid= -g "$REAPER_CLEANUP_PGID" | /usr/bin/awk -v pgid="$REAPER_CLEANUP_PGID" '$2 == pgid { found=1 } END { exit !found }'; then
  echo "cleanup left members in its owned helper process group" >&2
  exit 1
fi
echo "PASS: sandboxed self-owned runner/watchdog normal, signal, timeout escalation, and cleanup cases"

# This is the EXACT parent/child protocol used by --engine-core-observe.
# No engine is loaded by these fixtures, including fault and blocked-wrapper cases.
# Reproduce the exact denial with ONLY the single scalar rule removed. Both
# branches use the same owned Core supervisor handshake and scratch. No target.
BASELINE_PROFILE="$SCRATCH/worker-no-pagesize.sb"
/usr/bin/grep -Fv '(allow sysctl-read (sysctl-name "hw.pagesize_compat"))' "$PROFILE" >"$BASELINE_PROFILE"
"$CORE_SUPERVISOR" "$BASELINE_PROFILE" "$CORE_FIXTURE" pagesize >"$SCRATCH/pagesize-denied.log" 2>&1
/usr/bin/grep -Fq 'sysconf_value=-1 sysconf_errno=1' "$SCRATCH/pagesize-denied.log"
/usr/bin/grep -Fq 'mib=6,7 mib_status=-1' "$SCRATCH/pagesize-denied.log"
"$CORE_SUPERVISOR" "$PROFILE" "$CORE_FIXTURE" pagesize-check >"$SCRATCH/pagesize-allowed.log" 2>&1
"$CORE_FIXTURE" pagesize-unconfined >"$SCRATCH/pagesize-reference.log"
reference_pagesize="$(/usr/bin/awk '/^pagesize_observation/ { split($3,a,"="); print a[2] }' "$SCRATCH/pagesize-reference.log")"
[[ "$reference_pagesize" =~ ^[1-9][0-9]*$ ]] || { echo "invalid public page size reference" >&2; exit 1; }
/usr/bin/grep -Fq "sysconf_value=$reference_pagesize sysconf_errno=0" "$SCRATCH/pagesize-allowed.log"
/usr/bin/grep -Fq "named_status=0 named_value=$reference_pagesize named_errno=0" "$SCRATCH/pagesize-allowed.log"
/usr/bin/grep -Fq "mib_status=0 mib_value=$reference_pagesize mib_errno=0" "$SCRATCH/pagesize-allowed.log"
/usr/bin/grep -Fq 'pagesize_mapping name=hw.pagesize_compat status=0 count=2 mib=6,7' "$SCRATCH/pagesize-reference.log"
/usr/bin/grep -Fq 'unrelated_scalar sysctl_name=hw.ncpu status=-1 errno=1' "$SCRATCH/pagesize-allowed.log"
/usr/bin/grep -Fq 'unrelated_scalar sysctl_name=hw.pagesize status=-1 errno=1' "$SCRATCH/pagesize-allowed.log"
echo "PASS: exact hw.pagesize_compat read alone fixes sysconf/MIB/name query to $reference_pagesize; hw.ncpu and modern hw.pagesize remain denied"
"$CORE_SUPERVISOR" "$PROFILE" "$CORE_FIXTURE" bootstrap-denied >"$SCRATCH/bootstrap-denied.log" 2>&1
/usr/bin/grep -Fq 'owned_bootstrap_check_in kr=1100 not_privileged=1 receive_is_null=1' "$SCRATCH/bootstrap-denied.log"
/usr/bin/grep -Fq 'target_exit_or_signal exit=0' "$SCRATCH/bootstrap-denied.log"
echo "PASS: own-only bootstrap_check_in under unchanged policy returns BOOTSTRAP_NOT_PRIVILEGED; no service permission added"

for capture_case in forwarded wrong-site absent partial invalid concurrent; do
  capture_mode="bootstrap-capture-$capture_case"
  start_runner "$CORE_SUPERVISOR" "$PROFILE" "$CORE_FIXTURE" "$capture_mode" >"$SCRATCH/$capture_mode.log" 2>&1
  start_watchdog 15 0.5
  wait_runner
  [[ "$RUNNER_STATUS" -eq 0 ]] || { /bin/cat "$SCRATCH/$capture_mode.log" >&2; exit 1; }
  /usr/bin/grep -Fq 'target_exit_or_signal signal=5' "$SCRATCH/$capture_mode.log" || { /bin/cat "$SCRATCH/$capture_mode.log" >&2; exit 1; }
  /usr/bin/grep -Fq 'parent_reaped=1' "$SCRATCH/$capture_mode.log"
  case "$capture_case" in
    forwarded)
      /usr/bin/grep -Fq 'owned_bootstrap_forwarded unchanged=1 original_raw32=1100 errno_equal=1 journal_exact=1 first_sample_retained=1' "$SCRATCH/$capture_mode.log"
      /usr/bin/grep -Fq 'parent_bootstrap_sample status=published source=owned_fixture caller_rva=0x0 raw32=1100 signed32=1100' "$SCRATCH/$capture_mode.log" ;;
    concurrent)
      /usr/bin/grep -Fq 'owned_bootstrap_concurrent threads=4 scalar_exact=1' "$SCRATCH/$capture_mode.log"
      /usr/bin/grep -Fq 'parent_bootstrap_sample status=published source=owned_fixture caller_rva=0x0 raw32=4294967295 signed32=-1' "$SCRATCH/$capture_mode.log" ;;
    wrong-site)
      /usr/bin/grep -Fq 'owned_bootstrap_wrong_site ignored=1; actual_call_forwarded=1' "$SCRATCH/$capture_mode.log"
      /usr/bin/grep -Fq 'parent_bootstrap_sample status=absent; raw32=unavailable' "$SCRATCH/$capture_mode.log" ;;
    absent) /usr/bin/grep -Fq 'parent_bootstrap_sample status=absent; raw32=unavailable' "$SCRATCH/$capture_mode.log" ;;
    partial) /usr/bin/grep -Fq 'parent_bootstrap_sample status=unpublished; raw32=unavailable' "$SCRATCH/$capture_mode.log" ;;
    invalid) /usr/bin/grep -Fq 'parent_bootstrap_sample status=invalid; raw32=unavailable' "$SCRATCH/$capture_mode.log" ;;
  esac
  captured_child="$(/usr/bin/awk '/^owned_processes / { split($4,c,"="); print c[2] }' "$SCRATCH/$capture_mode.log")"
  if /bin/ps -p "$captured_child" -o pid= | /usr/bin/grep -Eq '[0-9]'; then
    echo "bootstrap capture fixture child remains after reap" >&2; exit 1
  fi
done
echo "PASS: owned dylib forwards bootstrap unchanged with errno/ABI intact; exact-site scalar survives SIGTRAP/reap; wrong-site, absent, partial, invalid, concurrent and first-sample cases passed"
start_runner "$CORE_SUPERVISOR" "$PROFILE" "$CORE_FIXTURE" bootstrap-capture-parent-stop >"$SCRATCH/bootstrap-capture-parent-stop.log" 2>&1
start_watchdog 15 0.5
wait_runner
[[ "$RUNNER_STATUS" -eq 0 ]] || { /bin/cat "$SCRATCH/bootstrap-capture-parent-stop.log" >&2; exit 1; }
/usr/bin/grep -Fq 'owned_bootstrap_parent_stop_fixture=1; engine_loaded=0' "$SCRATCH/bootstrap-capture-parent-stop.log"
/usr/bin/grep -Fq 'parent_bootstrap_captured_stop=1' "$SCRATCH/bootstrap-capture-parent-stop.log"
/usr/bin/grep -Fq 'parent_reaped=1' "$SCRATCH/bootstrap-capture-parent-stop.log"
/usr/bin/awk '/^parent_hard_kill / { split($2,a,"="); split($3,g,"="); if (a[2] <= 1000 && g[2] <= 1000) ok=1 } END { exit !ok }' "$SCRATCH/bootstrap-capture-parent-stop.log"
echo "PASS: published synthetic engine scalar stops the owned parent immediately; TERM/KILL/reap completes within 1s"

"$CORE_SUPERVISOR" "$PROFILE" "$CORE_FIXTURE" journal-missing >"$SCRATCH/journal-missing.log" 2>&1 && missing_status=0 || missing_status=$?
[[ "$missing_status" -eq 3 ]] || { /bin/cat "$SCRATCH/journal-missing.log" >&2; exit 1; }
/usr/bin/grep -Fq 'core_not_attempted=1; no begin handshake' "$SCRATCH/journal-missing.log"
/usr/bin/grep -Fq 'parent_journal_coverage=unattached' "$SCRATCH/journal-missing.log"
for journal_case in journal-trap journal-partial journal-corrupt journal-bad-header journal-concurrent; do
  start_runner "$CORE_SUPERVISOR" "$PROFILE" "$CORE_FIXTURE" "$journal_case" >"$SCRATCH/$journal_case.log" 2>&1
  start_watchdog 15 1
  wait_runner
  [[ "$RUNNER_STATUS" -eq 0 ]] || { /bin/cat "$SCRATCH/$journal_case.log" >&2; exit 1; }
  /usr/bin/grep -Fq 'parent_reaped=1' "$SCRATCH/$journal_case.log"
  if [[ "$journal_case" == "journal-bad-header" ]]; then
    /usr/bin/grep -Fq 'parent_journal_invalid=1' "$SCRATCH/$journal_case.log"
  else
    /usr/bin/grep -Fq 'source=post_reap' "$SCRATCH/$journal_case.log"
    if [[ "$journal_case" == "journal-concurrent" ]]; then
      /usr/bin/grep -Fq 'observer_record_summary reserved=32 published=32 overflow=0' "$SCRATCH/$journal_case.log"
    else
      /usr/bin/grep -Fq 'handler_event_rejected_raw_id=0x00000007' "$SCRATCH/$journal_case.log"
    fi
  fi
done
/usr/bin/grep -Fq 'target_exit_or_signal signal=5' "$SCRATCH/journal-trap.log"
/usr/bin/grep -Fq 'parent_journal_wrapper_raw32=0 signed32=0' "$SCRATCH/journal-trap.log"
/usr/bin/grep -Fq 'observer_record_summary reserved=2 published=2' "$SCRATCH/journal-trap.log"
/usr/bin/grep -Fq 'target_exit_or_signal signal=9' "$SCRATCH/journal-partial.log"
/usr/bin/grep -Fq 'observer_record_summary reserved=3 published=2' "$SCRATCH/journal-partial.log"
/usr/bin/grep -Fq 'observer_record_unavailable index=2' "$SCRATCH/journal-partial.log"
/usr/bin/grep -Fq 'observer_record_unavailable index=0' "$SCRATCH/journal-corrupt.log"
echo "PASS: parent recovers bounded published callbacks after SIGTRAP/SIGKILL; partial/corrupt records and header rejected; concurrent writers survive fault"

for core_case in returned blocked fault early-exit; do
  set +e
  start_runner "$CORE_SUPERVISOR" "$PROFILE" "$CORE_FIXTURE" "$core_case" >"$SCRATCH/core-$core_case.log" 2>&1
  start_watchdog 70 1
  wait_runner
  core_status="$RUNNER_STATUS"
  set -e
  /usr/bin/grep -Fq 'parent_reaped=1' "$SCRATCH/core-$core_case.log" || { /bin/cat "$SCRATCH/core-$core_case.log" >&2; exit 1; }
  if [[ "$core_case" == "early-exit" ]]; then
    [[ "$core_status" -eq 3 ]] || { echo "early-exit fixture must fail closed" >&2; exit 1; }
    /usr/bin/grep -Fq 'core_not_attempted=1' "$SCRATCH/core-$core_case.log"
  else
    [[ "$core_status" -eq 0 ]] || { /bin/cat "$SCRATCH/core-$core_case.log" >&2; exit 1; }
    /usr/bin/grep -Fq 'parent_core_deadline_armed' "$SCRATCH/core-$core_case.log"
    if [[ "$core_case" == "fault" ]]; then
      /usr/bin/grep -Fq 'target_exit_or_signal signal=6' "$SCRATCH/core-$core_case.log"
    else
      /usr/bin/grep -Fq 'observer_cutoff_snapshot=printed' "$SCRATCH/core-$core_case.log"
      /usr/bin/grep -Fq 'handler_event_rejected_raw_id=0x00000007' "$SCRATCH/core-$core_case.log"
      /usr/bin/awk '/^parent_hard_kill / { split($2,a,"="); if (a[2] >= 5000 && a[2] <= 6000) ok=1 } END { exit !ok }' "$SCRATCH/core-$core_case.log" || { /bin/cat "$SCRATCH/core-$core_case.log" >&2; echo "absolute core deadline fixture failed" >&2; exit 1; }
    fi
  fi
done
echo "PASS: exact Core supervisor/handshake fixtures: returned, blocked, fault, early-exit; absolute <=6s kill and wait/reap"
# Signal the same real supervisor, not its sandboxed child. The child is in a
# different group and must be KILLed/reaped by that supervisor before it exits.
start_runner "$CORE_SUPERVISOR" "$PROFILE" "$CORE_FIXTURE" blocked >"$SCRATCH/core-interrupted.log" 2>&1
start_watchdog 5 0.5
for ((i=0; i<100; i++)); do
  /usr/bin/grep -Fq 'parent_core_deadline_armed' "$SCRATCH/core-interrupted.log" && break
  sleep 0.01
done
/usr/bin/grep -Fq 'parent_core_deadline_armed' "$SCRATCH/core-interrupted.log" || { echo "interrupted fixture never reached begin" >&2; exit 1; }
signal_runner_group TERM
wait_runner
[[ "$RUNNER_STATUS" -eq 3 ]] || { /bin/cat "$SCRATCH/core-interrupted.log" >&2; exit 1; }
/usr/bin/grep -Fq 'interrupted=15' "$SCRATCH/core-interrupted.log"
/usr/bin/grep -Fq 'parent_reaped=1' "$SCRATCH/core-interrupted.log"
start_runner "$CORE_SUPERVISOR" "$PROFILE" "$CORE_FIXTURE" blocked >"$SCRATCH/core-cleanup.log" 2>&1
for ((i=0; i<100; i++)); do
  /usr/bin/grep -Fq 'parent_core_deadline_armed' "$SCRATCH/core-cleanup.log" && break
  sleep 0.01
done
/usr/bin/grep -Fq 'parent_core_deadline_armed' "$SCRATCH/core-cleanup.log" || { echo "cleanup fixture never reached begin" >&2; exit 1; }
stop_runner
/usr/bin/grep -Fq 'interrupted=15' "$SCRATCH/core-cleanup.log"
/usr/bin/grep -Fq 'parent_reaped=1' "$SCRATCH/core-cleanup.log"
for core_case in returned blocked fault early-exit interrupted cleanup; do
  /usr/bin/awk '/^owned_processes / { split($3,p,"="); split($4,c,"="); split($5,g,"="); if (c[2] == g[2] && p[2] != g[2]) ok=1 } END { exit !ok }' "$SCRATCH/core-$core_case.log" || { echo "supervisor/child group separation failed" >&2; exit 1; }
  owned_child="$(/usr/bin/awk '/^owned_processes / { split($4,c,"="); print c[2] }' "$SCRATCH/core-$core_case.log")"
  if /bin/ps -p "$owned_child" -o pid= | /usr/bin/grep -Eq '[0-9]'; then
    echo "Core fixture child still present after reap (pid=$owned_child)" >&2
    exit 1
  fi
done
echo "PASS: actual Core supervisor interruption/cleanup reaps the separate owned child group; no fixture children remain"
if [[ "$CORE_FIXTURE_ONLY" -eq 1 ]]; then exit 0; fi

if [[ "$ENGINE_PROBE" -eq 1 ]]; then
  APPEX_INFO="$APPEX/Contents/Info.plist"
  EXPECTED_SHA256="c59e0b786d935aa1efeb3c0c9b1d051018af328236a3c279ba01ce80cdf35736"
  EXPECTED_WECHAT_VERSION="4.2.1"
  EXPECTED_APPEX_VERSION="2.5.9.26333"
  EXPECTED_APPEX_BUILD="9.26333"
  if [[ ! -f "$ENGINE" || ! -f "$APPEX_INFO" ]]; then
    echo "researched public WeChat AppEx payload/version is not present at its known bundle path" >&2
    exit 3
  fi
  ACTUAL_SHA256="$(/usr/bin/shasum -a 256 "$ENGINE" | /usr/bin/awk '{print $1}')"
  ACTUAL_WECHAT_VERSION="$(/usr/bin/plutil -extract CFBundleShortVersionString raw -o - "$APP/Contents/Info.plist")"
  ACTUAL_APPEX_VERSION="$(/usr/bin/plutil -extract CFBundleShortVersionString raw -o - "$APPEX_INFO")"
  ACTUAL_APPEX_BUILD="$(/usr/bin/plutil -extract CFBundleVersion raw -o - "$APPEX_INFO")"
  if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" || "$ACTUAL_WECHAT_VERSION" != "$EXPECTED_WECHAT_VERSION" || "$ACTUAL_APPEX_VERSION" != "$EXPECTED_APPEX_VERSION" || "$ACTUAL_APPEX_BUILD" != "$EXPECTED_APPEX_BUILD" ]]; then
    echo "public app payload identity differs from retained evidence; refusing stale-version load" >&2
    printf 'observed WeChat=%s AppEx=%s build=%s sha256=%s\n' "$ACTUAL_WECHAT_VERSION" "$ACTUAL_APPEX_VERSION" "$ACTUAL_APPEX_BUILD" "$ACTUAL_SHA256" >&2
    exit 3
  fi
  /usr/bin/codesign --verify --strict "$ENGINE"
  SIGNATURE="$(/usr/bin/codesign -dv --verbose=4 "$ENGINE" 2>&1)"
  printf '%s\n' "$SIGNATURE" | /usr/bin/grep -Fq 'Identifier=com.tencent.flue.framework'
  printf '%s\n' "$SIGNATURE" | /usr/bin/grep -Fq 'TeamIdentifier=5A4RE8SF68'
  printf 'Verified public payload identity: WeChat %s; AppEx %s (build %s); SHA-256 %s; Tencent signer %s.\n' \
    "$ACTUAL_WECHAT_VERSION" "$ACTUAL_APPEX_VERSION" "$ACTUAL_APPEX_BUILD" "$ACTUAL_SHA256" "5A4RE8SF68"
  echo "Running a 60-second-bounded sandboxed dlopen; Mach-O initialization code will execute."
  if [[ "$FACTORY_PROBE" -eq 1 ]]; then
    echo "Running GetBrowsingService once, with no arguments, in the disposable sandbox. No unknown object method is invoked."
  else
    echo "The helper only performs dlsym presence checks; no factory/C++ interface or applet is called."
  fi
  if [[ "$CORE_OBSERVE" -eq 1 ]]; then
    mkdir -m 700 "$SCRATCH/core-state"
    export WMPF_PROBE_CORE_CONFIG="{\"wmpf_root_dir\":\"$SCRATCH/core-state\"}"
    echo "One reject-only public Core observation; parent arms 5s before call, hard-kills by fixed 0.5s grace. No policy widening or retry."
    set +e
    start_runner "$CORE_SUPERVISOR" "$PROFILE" "$ENGINE_HOST" --core-observe >"$ENGINE_REPORT" 2>&1
    # The C parent enforces the precise 60s preflight + 5s Core + 500ms grace.
    # This outer watchdog only bounds failure of our own supervisor and gives
    # shell signal/EXIT cleanup a tracked process to notify and reap.
    start_watchdog 70 1
    wait_runner
    core_status="$RUNNER_STATUS"
    set -e
    unset WMPF_PROBE_CORE_CONFIG
    /bin/cat "$ENGINE_REPORT"
    exit "$core_status"
  fi
  if [[ "$FACTORY_PROBE" -eq 1 ]]; then
    if [[ "$ACTIVITY_PROBE" -eq 1 ]]; then
      ENGINE_MODE="--activity-probe"
    elif [[ "$CONTRACT_PROBE" -eq 1 ]]; then
      ENGINE_MODE="--contract-probe"
    else
      ENGINE_MODE="--call-browsing-factory"
    fi
    start_runner /usr/bin/sandbox-exec -f "$PROFILE" "$ENGINE_HOST" "$ENGINE_MODE" >"$ENGINE_REPORT" 2>&1
  else
    start_runner /usr/bin/sandbox-exec -f "$PROFILE" "$ENGINE_HOST" >"$ENGINE_REPORT" 2>&1
  fi
  start_watchdog 60 0.5
  wait_runner
  ENGINE_STATUS="$RUNNER_STATUS"
  if [[ "$ENGINE_STATUS" -ne 0 ]]; then
    /bin/cat "$ENGINE_REPORT" >&2
    echo "isolated engine dlopen probe exited with status $ENGINE_STATUS" >&2
    exit "$ENGINE_STATUS"
  fi
  /bin/cat "$ENGINE_REPORT"
  if [[ "$FACTORY_PROBE" -eq 1 ]]; then
    /usr/bin/grep -Fq 'factory_call=returned; result=non_null' "$ENGINE_REPORT" || { echo "factory did not return a non-null object" >&2; exit 1; }
    /usr/bin/grep -Fq 'object_address_points_probe: readable=1 primary_rva=0xb4aedf8 secondary_rva=0xb4aeef0 primary_same_engine=1 secondary_same_engine=1 relation_primary_plus_0xf8=1 primary_read_only=1 secondary_read_only=1' "$ENGINE_REPORT" || { echo "factory address-point checks failed" >&2; exit 1; }
    /usr/bin/grep -Fq 'primary_method_prefix_probe: bounded_8_pointer_read=1 read_only=1' "$ENGINE_REPORT" || { echo "primary method prefix was not safely read" >&2; exit 1; }
    /usr/bin/grep -Fq 'primary_method_0=engine_rva:0x974b1d0; identified=QueryInterface; no call yet' "$ENGINE_REPORT" || { echo "QueryInterface primary method was not identified" >&2; exit 1; }
    for method in {1..7}; do
      /usr/bin/grep -Eq "^primary_method_${method}=engine_rva:0x[0-9a-f]+$" "$ENGINE_REPORT" || { echo "primary method $method did not resolve to the engine image" >&2; exit 1; }
    done
    if [[ "$CONTRACT_PROBE" -eq 1 ]]; then
      /usr/bin/grep -Fq 'GetAppletPublicLibVersion_probe=verified; rva=0x364d358; return_u32=1667; expected_u32=1667' "$ENGINE_REPORT" || { echo "Applet public library version contract failed" >&2; exit 1; }
      /usr/bin/grep -Fq 'GetXwebVersion_probe=verified; rva=0x364d360; return_u32=26333; expected_u32=26333' "$ENGINE_REPORT" || { echo "Xweb version contract failed" >&2; exit 1; }
      /usr/bin/grep -Fq 'query_interface_null_out=returned; signed32=-1; unsigned32=4294967295; x1_name=IAppletManagerV3; x2_is_null=1' "$ENGINE_REPORT" || { echo "QueryInterface null-output rejection contract failed" >&2; exit 1; }
      /usr/bin/grep -Fq 'query_interface_null_out_contract=verified;' "$ENGINE_REPORT" || { echo "QueryInterface contract verification marker missing" >&2; exit 1; }
      echo "PASS: version leaves and QueryInterface null-output contract verified without business initialization"
      if [[ "$ACTIVITY_PROBE" -eq 1 ]]; then
        /usr/bin/grep -Fq 'activity_probe_result=' "$ENGINE_REPORT" || { echo "activity probe result marker missing" >&2; exit 1; }
        if /usr/bin/grep -Fq 'activity_probe_result=observed;' "$ENGINE_REPORT"; then
          echo "PASS: bounded factory activity markers observed without Core/handler/TLS calls"
        else
          echo "PASS: bounded factory activity window completed with activity markers unobserved"
        fi
      fi
    else
      echo "PASS: version-pinned factory address points and primary method prefix verified without invocation"
    fi
  fi
fi
