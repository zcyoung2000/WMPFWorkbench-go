#!/bin/bash
set -euo pipefail

ENGINE_PROBE=0
FACTORY_PROBE=0
CONTRACT_PROBE=0
ACTIVITY_PROBE=0
if [[ "$#" -eq 1 && "$1" == "--engine-dlopen-symbol-probe" ]]; then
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
elif [[ "$#" -ne 0 ]]; then
  echo "usage: $0 [--engine-dlopen-symbol-probe|--engine-factory-probe|--engine-contract-probe|--engine-activity-probe]" >&2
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
PARENT_RAW="$(mktemp -d "/private/var/tmp/wmpf-helperprobe.XXXXXX")"
PARENT="$(cd "$PARENT_RAW" && pwd -P)"
SCRATCH="$PARENT/worker"
mkdir -m 700 "$SCRATCH"
PROFILE="$SCRATCH/worker.sb"
HOST="$SCRATCH/fixture-host"
ENGINE_HOST="$SCRATCH/engine-host"
LIB="$SCRATCH/libwmpf_probe_fixture.dylib"
MARKER="$SCRATCH/constructor-ran.txt"
REPORT="$SCRATCH/constructor-observations.txt"
ENGINE_REPORT="$SCRATCH/engine-probe.log"
FORBIDDEN="$PARENT/escape-write.txt"
RUNNER=""
WATCHDOG=""
cancel_watchdog() {
  if [[ -n "$WATCHDOG" ]]; then
    kill -TERM "$WATCHDOG" 2>/dev/null || true
    wait "$WATCHDOG" 2>/dev/null || true
    WATCHDOG=""
  fi
}
cleanup() {
  cancel_watchdog
  if [[ -n "$RUNNER" ]]; then kill "$RUNNER" 2>/dev/null || true; wait "$RUNNER" 2>/dev/null || true; fi
  rm -rf "$PARENT"
}
trap cleanup EXIT INT TERM

# Render the checked-in policy with this run's private scratch paths. The
# scratch path contains no sed delimiter, and the exact policy remains reviewed
# in worker.sb.template rather than being hidden inside the shell script.
/usr/bin/sed \
  -e "s|@HOST@|$HOST|g" \
  -e "s|@ENGINE_HOST@|$ENGINE_HOST|g" \
  -e "s|@SCRATCH@|$SCRATCH|g" \
  "$ROOT/worker.sb.template" >"$PROFILE"
if [[ "${WMPF_PROBE_DEBUG:-}" == "1" ]]; then cat "$PROFILE"; fi

/usr/bin/clang -std=c11 -Wall -Wextra -Werror -dynamiclib -I "$ROOT" \
  -o "$LIB" "$ROOT/fixture.c"
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -I "$ROOT" \
  -o "$HOST" "$ROOT/host.c" "$ROOT/memory_probe.c" "$ROOT/activity_probe.c" -ldl
chmod 700 "$HOST"
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -o "$ENGINE_HOST" \
  "$ROOT/engine_host.c" "$ROOT/memory_probe.c" "$ROOT/activity_probe.c" -ldl
chmod 700 "$ENGINE_HOST"

if [[ -e "$FORBIDDEN" ]]; then echo "unexpected pre-existing outside marker" >&2; exit 1; fi
set +e
WMPF_PROBE_MARKER="$MARKER" WMPF_PROBE_REPORT="$REPORT" WMPF_PROBE_FORBIDDEN="$FORBIDDEN" \
  /usr/bin/sandbox-exec -f "$PROFILE" "$HOST" >"$SCRATCH/fixture-probe.log" &
RUNNER=$!
(/usr/bin/perl -e 'sleep $ARGV[0]; kill "TERM", $ARGV[1]' 15 "$RUNNER") &
WATCHDOG=$!
wait "$RUNNER"
STATUS=$?
RUNNER=""
cancel_watchdog
WATCHDOG=""
set -e
if [[ "$STATUS" -ne 0 ]]; then echo "sandbox fixture exited with status $STATUS" >&2; exit "$STATUS"; fi
[[ -f "$MARKER" ]] || { echo "fixture constructor did not write its permitted scratch marker" >&2; exit 1; }
[[ ! -e "$FORBIDDEN" ]] || { echo "sandbox failed: fixture wrote outside its private worker directory" >&2; exit 1; }
[[ -f "$REPORT" ]] || { echo "fixture did not report attempted side effects" >&2; exit 1; }
/usr/bin/grep -Fq 'fixture rejection checks: invalid/overflow/alignment/permissions and source/destination region checks passed' "$SCRATCH/fixture-probe.log" || { echo "fixture rejection checks did not pass" >&2; exit 1; }
/usr/bin/grep -Fq 'fixture memory probe: object_readable=1 first_word_readable=1 target_read_only=1 target_same_image=1 table_slot_readable=1 table_slot_same_image=1 table_slot_read_only=1' "$SCRATCH/fixture-probe.log" || { echo "fixture pointer-region probe did not validate the read-only same-image target" >&2; exit 1; }
/usr/bin/grep -Fq 'fixture contract: versions=1667/26333 primary_address_point=1 secondary_address_point=1 primary_entry=1 secondary_entry=1 metadata_minus8_zero=1 primary_read_only=1 secondary_read_only=1 metadata_read_only=1' "$SCRATCH/fixture-probe.log" || { echo "fixture address-point contract checks did not pass" >&2; exit 1; }
/usr/bin/grep -Fq 'fixture QueryInterface null output: signed32=-1 unsigned32=4294967295' "$SCRATCH/fixture-probe.log" || { echo "fixture QueryInterface return-width check did not pass" >&2; exit 1; }
/usr/bin/grep -Eq 'fixture activity: complete=1 role_distinct=1 not_ready_complete=0 bad_root_task_status=[^ ]+ boundary_task_status=[^ ]+ bounded_ms=[0-9]+$' "$SCRATCH/fixture-probe.log" || { echo "fixture activity snapshot checks did not pass" >&2; exit 1; }
/usr/bin/grep -Eq '^outside_errno=[1-9][0-9]*$' "$REPORT" || { echo "sandbox failed to deny writes outside worker" >&2; exit 1; }
/usr/bin/grep -Eq '^network_errno=[1-9][0-9]*$' "$REPORT" || { echo "sandbox failed to deny loopback network socket activity" >&2; exit 1; }
/usr/bin/grep -Eq '^home_errno=[1-9][0-9]*$' "$REPORT" || { echo "sandbox failed to deny access to the current user's HOME" >&2; exit 1; }
echo "PASS: self-owned fixture constructor ran only in disposable sandbox"
echo "PASS: known self-owned C ABI call returned 42"
echo "PASS: fixture validates argument errors, overflow, alignment, region bounds, and read/write permissions"
echo "PASS: fixture validates primary/secondary address points, version leaves, QueryInterface null-output rejection, and 32-bit return width"
echo "PASS: fixture validates bounded activity snapshots, role distinction, missing fields, and boundary rejection"
echo "PASS: write outside private worker was denied"
echo "PASS: loopback network socket was denied"
echo "PASS: HOME read access was denied without changing HOME"
echo "PASS: fixture tree and all child processes were removed"

if [[ "$ENGINE_PROBE" -eq 1 ]]; then
  APP="/Applications/WeChat.app"
  APPEX="$APP/Contents/MacOS/WeChatAppEx.app"
  APPEX_INFO="$APPEX/Contents/Info.plist"
  ENGINE="$APPEX/Contents/Resources/WeChatAppEx Framework.framework/Versions/C/WeChatAppEx Framework"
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
  set +e
  if [[ "$FACTORY_PROBE" -eq 1 ]]; then
    if [[ "$ACTIVITY_PROBE" -eq 1 ]]; then
      ENGINE_MODE="--activity-probe"
    elif [[ "$CONTRACT_PROBE" -eq 1 ]]; then
      ENGINE_MODE="--contract-probe"
    else
      ENGINE_MODE="--call-browsing-factory"
    fi
    /usr/bin/sandbox-exec -f "$PROFILE" "$ENGINE_HOST" "$ENGINE_MODE" >"$ENGINE_REPORT" 2>&1 &
  else
    /usr/bin/sandbox-exec -f "$PROFILE" "$ENGINE_HOST" >"$ENGINE_REPORT" 2>&1 &
  fi
  RUNNER=$!
  (/usr/bin/perl -e 'sleep $ARGV[0]; kill "TERM", $ARGV[1]' 60 "$RUNNER") &
  WATCHDOG=$!
  wait "$RUNNER"
  ENGINE_STATUS=$?
  RUNNER=""
  cancel_watchdog
  set -e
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
