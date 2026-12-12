namespace identity_bearer;
import std;
import .internal.bearer_sha;
struct Grant { digest: u8[32] = [0; 32], subject: u8[..253] = "", from_time: i64 = 0, expires: i64 = 0, revoked: bool = false, }
fn bearer_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; } if rc == 1 { return "missing or duplicate authorization"; } if rc == 2 { return "invalid bearer syntax"; } if rc == 3 { return "unknown or ambiguous subject"; } if rc == 4 { return "outside validity interval"; } return "revoked";
}
fn parse_token(value: const u8[:], out: u8[>..]&) -> i64 {
    if value.len < 8 || value.len > 16448 || value[6] != 32 { return 2; }
    let scheme = "bearer"; for i in 6 { let c = value[i]; if c != scheme[i] && c != scheme[i] - 32 { return 2; } }
    var pos = 7; while pos < value.len && value[pos] == 32 { pos += 1; }
    let token = value[pos..]; if token.len == 0 || token.len > 16384 || token[0] == 61 { return 2; }
    var padding = false; for c in token { if c == 61 { padding = true; } else if padding || (!ascii::is_alnum(c) && !contains("-._~+/", c)) { return 2; } }
    let copy = str(token); out.clear(); out.append(copy); return 0;
}
// Input is the complete set of Authorization field values, before header folding.
fn extract(values: const u8[:][:], out: u8[>..]&) -> i64 {
    if values.len != 1 { return 1; } return parse_token(values[0], out);
}
fn fingerprint(token: const u8[:]) -> u8[32] { return bearer_sha::sha256(token); }
fn authorize(values: const u8[:][:], grants: const Grant[:], now: i64, subject: u8[>..]&) -> i64 {
    var token = str(""); let rc = extract(values, token); if rc != 0 { return rc; }
    let hash = fingerprint(token); var hit = -1;
    for i in grants.len { var diff: u8 = 0; for j in 32 { diff |= hash[j] ^ grants[i].digest[j]; }
        if diff == 0 { if hit >= 0 { return 3; } hit = i; } }
    if hit < 0 || grants[hit].subject.len == 0 || contains(grants[hit].subject, 0) { return 3; }
    let g = grants[hit]; if g.revoked { return 5; } if g.from_time < 0 || now < g.from_time || now >= g.expires { return 4; }
    subject.clear(); subject.append(g.subject); return 0;
}
