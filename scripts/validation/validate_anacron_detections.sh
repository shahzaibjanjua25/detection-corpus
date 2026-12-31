#!/usr/bin/env bash
# Lab validation for the CVE-2026-159651 anacron detections.
# Run on a DISPOSABLE Debian/Ubuntu VM with your sensor installed.
# Nothing here triggers the real backdoor: the payload preimage for the
# hardcoded SHA-256 is not public, so the exec path is validated with a stub.
set -u
PASS=0; FAIL=0
ok(){ echo "  [ok]   $1"; PASS=$((PASS+1)); }
no(){ echo "  [FAIL] $1"; FAIL=$((FAIL+1)); }

echo "== 1. Exposure check: is this host running an affected build? =="
dpkg -l anacron 2>/dev/null | awk '/^ii/{print "  installed:", $3}'
apt-cache policy anacron 2>/dev/null | sed -n 's/^  Installed:/  policy installed:/p'
if [ -f /usr/sbin/anacron ]; then
    if grep -caF 'AAAAAAABKCDX8ts7Ik86X-Q2VTTTxku_iT9TKb6r1pjTxl-5OWTQHS91c3Ivc2Jpbi9hbmFjcm9u' \
         /usr/sbin/anacron 2>/dev/null | grep -qv '^0$'; then
        echo "  >> AFFECTED BUILD: trigger digest present in /usr/sbin/anacron"
    else
        echo "  >> marker absent (build appears clean or already fixed)"
    fi
fi

echo "== 2. Forensic sweep: did a trigger file already fire? =="
grep -laF 'Message-ID:1_LbOyJPOl_kNlU008ZLv4k_Uym-q9aY08ZfuTlk0B0=' /tmp/anacron-* 2>/dev/null \
  && echo "  >> PRESERVE THESE FILES - do not delete" \
  || echo "  >> no triggered file present (does not rule out prior execution)"
find /tmp -maxdepth 1 -name 'anacron-*' -size 4096c 2>/dev/null \
  | sed 's/^/  pre-trigger candidate (exactly 4096 bytes): /'

echo "== 3. POSITIVE replay: trigger-file rule (file_event) =="
# Planted by a non-anacron process, which is the rule's discriminator.
TRIG="/tmp/anacron-$(head -c 16 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 7)"
head -c 4096 /dev/zero > "$TRIG" && ok "created $TRIG (4096 bytes) - expect ONE file_event alert"
ls -l "$TRIG" | sed 's/^/         /'

echo "== 4. POSITIVE replay: unexpected-child rule (process_creation) =="
# Stub named 'anacron' that forks and execs, reproducing the parent/child shape
# the backdoor produces without needing the real payload.
TD=$(mktemp -d); cat > "$TD/stub.c" <<'CEOF'
#include <unistd.h>
int main(void){ if(fork()==0){ execl("/usr/bin/id","id",(char*)0); } sleep(1); return 0; }
CEOF
if command -v gcc >/dev/null 2>&1; then
    gcc -o "$TD/anacron" "$TD/stub.c" 2>/dev/null && "$TD/anacron" >/dev/null 2>&1 \
      && ok "stub ran: expect ONE process_creation alert (ParentImage=*/anacron, Image=/usr/bin/id)" \
      || no "stub failed to build or run"
else
    no "gcc not installed - cannot run the exec-path replay"
fi

echo "== 5. NEGATIVE replay: normal anacron operation must NOT alert =="
if command -v anacron >/dev/null 2>&1; then
    anacron -f -n 2>/dev/null | sed 's/^/         /'
    ok "forced anacron run complete - children should be sh/run-parts only, expect NO alert"
else
    no "anacron not installed"
fi
echo "  note: also confirm the log does not read 'Normal exit (0 jobs run)' on a day jobs were due"

echo
echo "== cleanup =="
rm -f "$TRIG"; rm -rf "$TD"; echo "  removed replay artefacts"
echo
echo "== result: $PASS ok, $FAIL failed =="
echo "Record sensor alert counts against each step and attach to the PR."
