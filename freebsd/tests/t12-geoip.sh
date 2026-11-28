# shellcheck shell=sh
# T12 — Geo-IP on real pf (#704, #735). A tiny GeoLite2 Country CSV release
# is uploaded through the API; the client side of the test path plays the
# WAN. Proves on a real kernel that:
#   1. a geo-IP block wins over an operator `pass quick` (#735: the anchor
#      used to be hooked after `aifw`, whose quick rules decided first);
#   2. blocks land in the merged ROOT table the anchor references, never a
#      table defined inside the anchor (#704);
#   3. an outbound block refuses connections to the country;
#   4. the allow-list drops a source outside the allowed countries while
#      WAN-local / private sources stay reachable;
#   5. blocking cuts connections that were already established (when
#      states are interface-bound, as on the appliance);
#   6. pf's label counters feed the blocked-traffic totals.

PORT=8087
HOLD_PORT=8088
MARKER=/tmp/aifwfx-t12-marker
ANCHOR=aifw-geoip
T_IN=aifw_geoip_block_in
T_OUT=aifw_geoip_block_out
T_ALLOW=aifw_geoip_allow_in
WAN_IF="${EPAIR_C}a"
WAN2_IF="${EPAIR_S}a"
# A public source address for the allow-list check: WAN-local and private
# addresses are always allowed, so the client jail also speaks from this.
FOREIGN_IP=198.51.100.2
T12_DIR="$WORK_DIR/t12-geoip"
mkdir -p "$T12_DIR"

# AQ = the client side (and the foreign source), AU = the server side.
cat > "$T12_DIR/GeoLite2-Country-Blocks-IPv4.csv" <<CSV
network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider
${CLIENT_IP%.*}.0/24,6697173,6697173,,0,0
${FOREIGN_IP%.*}.0/24,6697173,6697173,,0,0
${SERVER_IP%.*}.0/24,2077456,2077456,,0,0
CSV
cat > "$T12_DIR/GeoLite2-Country-Locations-en.csv" <<CSV
geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union
6697173,en,AN,Antarctica,AQ,Antarctica,0
2077456,en,OC,Oceania,AU,Australia,0
CSV

pf_snapshot() { # $1 = label
    {
        echo "=== $1 @ $(date -u '+%H:%M:%S')"
        for t in $T_IN $T_OUT $T_ALLOW; do echo "--- root $t"; $PFCTL -t "$t" -T show; done
        echo "--- pfctl -sr (hook order)"; $PFCTL -sr
        echo "--- pfctl -a $ANCHOR -vvsr"; $PFCTL -a "$ANCHOR" -vvsr
        echo "--- pfctl -a $ANCHOR -sl"; $PFCTL -a "$ANCHOR" -sl
    } >> "$RESULTS_DIR/t12-diag.txt" 2>&1
}
: > "$RESULTS_DIR/t12-diag.txt"
policy() { api GET /api/v1/geoip/policy | jq -c "$1"; }

# 0. Baseline: anchor empty; hook order puts the geo-IP anchor before aifw.
[ -z "$(pfctl_anchor_rules $ANCHOR)" ] || fail "anchor $ANCHOR not empty before the test"
ORDER=$($PFCTL -sr 2>/dev/null | grep -n '^anchor "aifw' | tr '\n' ' ')
note "main ruleset hooks: $ORDER"
G=$($PFCTL -sr | grep -n '^anchor "aifw-geoip"' | cut -d: -f1)
F=$($PFCTL -sr | grep -n '^anchor "aifw" ' | cut -d: -f1)
[ -n "$G" ] && [ -n "$F" ] && [ "$G" -lt "$F" ] || fail "aifw-geoip (line $G) must be hooked before aifw (line $F)"

# The client side and the server side both play WAN (inbound + outbound).
api PUT "/api/v1/interfaces/$WAN_IF/role" '{"role":"WAN"}' >/dev/null || fail "set $WAN_IF WAN role"
api PUT "/api/v1/interfaces/$WAN2_IF/role" '{"role":"WAN"}' >/dev/null || fail "set $WAN2_IF WAN role"

# The foreign source: an alias in the client jail, routed back via the client.
jx_client ifconfig "${EPAIR_C}b" inet "$FOREIGN_IP/32" alias
route -q add -host "$FOREIGN_IP" "$CLIENT_IP" >/dev/null
foreign_can_reach() { jx_client nc -z -w 3 -s "$FOREIGN_IP" "$1" "$2" >/dev/null 2>&1; }

# 1. Upload the release.
UP=$(curl -sS -m 30 -w '\n%{http_code}' -X POST "$API_BASE/api/v1/geoip/database/upload" \
    -H "Authorization: Bearer $TOKEN" \
    -F "blocks=@$T12_DIR/GeoLite2-Country-Blocks-IPv4.csv" \
    -F "locations=@$T12_DIR/GeoLite2-Country-Locations-en.csv")
UP_CODE=$(printf '%s' "$UP" | tail -1)
UP_BODY=$(printf '%s' "$UP" | sed '$d')
[ "$UP_CODE" = 200 ] || fail "upload returned HTTP $UP_CODE: $UP_BODY"
[ "$(printf '%s' "$UP_BODY" | jq -r '.cidrs')" = 3 ] || fail "expected 3 networks after upload: $UP_BODY"

# 2. An operator rule opens the test ports for everyone.
PASS_ID=$(add_rule '{"action":"pass","direction":"in","protocol":"tcp","dst_addr":"'"$SERVER_IP"'","dst_port_start":'$PORT',"dst_port_end":'$HOLD_PORT',"label":"t12-pass"}') || fail "create pass"
api_reload || fail "reload pass"
server_listen_once $PORT $MARKER
client_can_reach "$SERVER_IP" $PORT || fail "operator pass rule did not open the path"

# A long-lived connection that the block must cut (step 5).
jx_server sh -c "(nc -l $HOLD_PORT >/dev/null 2>&1 &)"
sleep 1
jx_client sh -c "(sleep 60 | nc $SERVER_IP $HOLD_PORT >/dev/null 2>&1 &)"
sleep 1
$PFCTL -ss | grep -q "$SERVER_IP:$HOLD_PORT" || fail "held connection never got a state"

# 3. BLOCK AQ inbound. It must win over the operator pass (#735).
AQ_ID=$(api POST /api/v1/geoip '{"country_code":"AQ","action":"block","direction":"in"}' | jq -r '.data.id') || fail "create AQ block"
RULES=$(pfctl_anchor_rules $ANCHOR)
note "anchor rules:"; printf '%s\n' "$RULES" | sed 's/^/      /'
printf '%s\n' "$RULES" | grep -q "block drop in quick on .*$WAN_IF.* from <$T_IN>" || fail "WAN-bound block rule for <$T_IN> missing"
printf '%s\n' "$RULES" | grep -q "^table" && fail "anchor defines a table itself — root entries would be shadowed (#704)"
$PFCTL -t "$T_IN" -T test "$CLIENT_IP" >/dev/null 2>&1 || fail "$CLIENT_IP not in root table $T_IN"
pf_snapshot after-block
server_listen_once $PORT $MARKER
client_can_reach "$SERVER_IP" $PORT && fail "AQ block did not beat the operator pass rule (#735)"
note "geo-IP block beat the operator pass quick"

# 5. The established connection was cut when the block applied. Only
#    interface-bound states can be attributed to the WAN (the appliance
#    sets `state-policy if-bound`); with floating states ("all") the sweep
#    deliberately leaves inbound states alone rather than guess.
if $PFCTL -ss | grep "$SERVER_IP:$HOLD_PORT" | grep -q "^$WAN_IF "; then
    fail "held connection on $WAN_IF survived the block"
elif $PFCTL -ss | grep "$SERVER_IP:$HOLD_PORT" | grep -q "^all "; then
    note "floating states: inbound sweep skipped by design"
else
    note "held connection cut"
fi

# 6. The block's label counter shows dropped packets.
PK=$(policy '.data.traffic.inbound.packets')
note "blocked inbound packets: $PK"
[ "${PK:-0}" -gt 0 ] 2>/dev/null || fail "blocked-traffic counter did not move: $(policy '.data.traffic')"
VERDICT=$(api GET "/api/v1/geoip/check/$CLIENT_IP" | jq -c '.data.verdict')
[ "$(printf '%s' "$VERDICT" | jq -r '.blocked_in')" = true ] || fail "check endpoint disagrees: $VERDICT"

# 4a. Outbound: AQ off, block AU (the server side) outbound only.
api DELETE "/api/v1/geoip/$AQ_ID" >/dev/null || fail "delete AQ"
AU_ID=$(api POST /api/v1/geoip '{"country_code":"AU","action":"block","direction":"out"}' | jq -r '.data.id') || fail "create AU out block"
pfctl_anchor_rules $ANCHOR | grep -q "block return out quick on .* to <$T_OUT>" || fail "outbound rule missing"
[ -z "$($PFCTL -t "$T_IN" -T show 2>/dev/null)" ] || fail "$T_IN not emptied after AQ was deleted"
server_listen_once $PORT $MARKER
client_can_reach "$SERVER_IP" $PORT && fail "outbound AU block did not refuse client -> server"
OUT=$(policy '.data.traffic.outbound.packets')
[ "${OUT:-0}" -gt 0 ] 2>/dev/null || fail "outbound counter did not move"
api DELETE "/api/v1/geoip/$AU_ID" >/dev/null || fail "delete AU"

# 4b. Allow-list AU: the foreign AQ source is dropped, the WAN-local client
#     (private, on the WAN subnet) still gets through.
ALLOW_ID=$(api POST /api/v1/geoip '{"country_code":"AU","action":"allow"}' | jq -r '.data.id') || fail "create AU allow"
pfctl_anchor_rules $ANCHOR | grep -q "block drop in quick on .* from ! <$T_ALLOW>" || fail "allow-list rule missing"
pfctl_anchor_rules $ANCHOR | grep -q "^pass" && fail "geo-IP emitted a pass rule"
pf_snapshot allowlist
server_listen_once $PORT $MARKER
foreign_can_reach "$SERVER_IP" $PORT && fail "allow-list let a non-listed public source through"
server_listen_once $PORT $MARKER
client_can_reach "$SERVER_IP" $PORT || fail "allow-list cut off a WAN-local/private source"
[ "$(policy '.data.mode')" = '"allowlist"' ] || fail "policy mode: $(policy '.data.mode')"

# 7. Delete everything: anchor and tables empty.
api DELETE "/api/v1/geoip/$ALLOW_ID" >/dev/null || fail "delete AU allow"
[ -z "$(pfctl_anchor_rules $ANCHOR)" ] || fail "anchor still has rules after deleting every rule"
for t in $T_IN $T_OUT $T_ALLOW; do
    [ -z "$($PFCTL -t "$t" -T show 2>/dev/null)" ] || fail "$t not empty at the end"
done
save_pf_artifacts t12

api DELETE "/api/v1/rules/$PASS_ID" >/dev/null || fail "delete pass"
api_reload >/dev/null || true
route -q delete -host "$FOREIGN_IP" >/dev/null 2>&1 || true
api DELETE "/api/v1/interfaces/$WAN_IF/role" >/dev/null || true
api DELETE "/api/v1/interfaces/$WAN2_IF/role" >/dev/null || true

[ "$FAILURES" = 0 ] || exit 1
exit 0
