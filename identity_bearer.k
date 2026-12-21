namespace identity_bearer;
import std;
import os;
import .internal.bearer_sha;
struct Grant { digest: u8[32] = [0; 32], subject: u8[..253] = "", from_time: i64 = 0, expires: i64 = 0, revoked: bool = false, }
inline fn bearer_diagnostic(rc: i64) -> const u8[:] {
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
inline fn extract(values: const u8[:][:], out: u8[>..]&) -> i64 {
    if values.len != 1 { return 1; } return parse_token(values[0], out);
}
inline fn fingerprint(token: const u8[:]) -> u8[32] { return bearer_sha::sha256(token); }
inline fn authorize(values: const u8[:][:], grants: const Grant[:], now: i64, subject: u8[>..]&) -> i64 {
    var token = str(""); let rc = extract(values, token); if rc != 0 { return rc; }
    let hash = fingerprint(token); var hit = -1;
    for i in grants.len { var diff: u8 = 0; for j in 32 { diff |= hash[j] ^ grants[i].digest[j]; }
        if diff == 0 { if hit >= 0 { return 3; } hit = i; } }
    if hit < 0 || grants[hit].subject.len == 0 || contains(grants[hit].subject, 0) { return 3; }
    let g = grants[hit]; if g.revoked { return 5; } if g.from_time < 0 || now < g.from_time || now >= g.expires { return 4; }
    subject.clear(); subject.append(g.subject); return 0;
}

// --- Kubernetes cluster-bootstrap token rules (k8s.io/cluster-bootstrap) ---

inline fn bootstrap_lower_alnum(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}
inline fn bootstrap_id_valid(id: const u8[:]) -> bool {
    if id.len != 6 { return false; }
    for c in id { if !bootstrap_lower_alnum(c) { return false; } }
    return true;
}
inline fn bootstrap_secret_valid(sec: const u8[:]) -> bool {
    if sec.len != 16 { return false; }
    for c in sec { if !bootstrap_lower_alnum(c) { return false; } }
    return true;
}
inline fn bootstrap_token_parse(raw: const u8[:], id_out: u8[..6]&, sec_out: u8[..16]&) -> bool {
    if raw.len != 23 || raw[6] != '.' { return false; }
    let id = raw[..6];
    let sec = raw[7..];
    if !bootstrap_id_valid(id) || !bootstrap_secret_valid(sec) { return false; }
    id_out = id;
    sec_out = sec;
    return true;
}
inline fn bootstrap_secret_name(id: const u8[:], out: u8[>..]&) -> bool {
    if !bootstrap_id_valid(id) { return false; }
    out.clear();
    out.append("bootstrap-token-");
    out.append(id);
    return true;
}
fn bootstrap_token_generate(id_out: u8[..6]&, sec_out: u8[..16]&, full_out: u8[>..]&) -> bool {
    let alphabet = "0123456789abcdefghijklmnopqrstuvwxyz";
    var raw: u8[22] = [0; 22];
    var filled = 0;
    var attempts = 0;
    while filled < 22 && attempts < 32 {
        var rnd: u8[64] = [0; 64];
        if !random_bytes(rnd[..]) { return false; }
        for b in rnd {
            if b < 252 && filled < 22 {
                raw[filled] = alphabet[b % 36];
                filled += 1;
            }
        }
        attempts += 1;
    }
    if filled != 22 { return false; }
    id_out = raw[..6];
    sec_out = raw[6..22];
    full_out.clear();
    full_out.append(raw[..6]);
    full_out.push('.');
    full_out.append(raw[6..22]);
    return true;
}
inline fn bootstrap_group_valid(group: const u8[:]) -> bool {
    if group.len <= 21 || group.len > 128 { return false; }
    if !starts_with(group, "system:bootstrappers:") { return false; }
    let tail = group[21..];
    if tail[0] == ':' || tail[tail.len - 1] == ':' || tail[0] == '-' || tail[tail.len - 1] == '-' { return false; }
    var prev_colon = false;
    for c in tail {
        let ok = bootstrap_lower_alnum(c) || c == '-' || c == '.' || c == ':' || c == '_';
        if !ok || (c == ':' && prev_colon) { return false; }
        prev_colon = c == ':';
    }
    return true;
}
fn bootstrap_groups_valid(csv: const u8[:]) -> bool {
    if csv.len == 0 || csv.len > 512 { return false; }
    var seen: u8[..128][16] = [""; 16];
    var count = 0;
    for part in split(csv, ',') {
        if count >= 16 || !bootstrap_group_valid(part) { return false; }
        for i in count { if seen[i][..] == part { return false; } }
        seen[count] = part;
        count += 1;
    }
    return count > 0;
}
inline fn bootstrap_usage_valid(usage: const u8[:]) -> bool {
    if usage.len == 0 || usage.len > 63 { return false; }
    for c in usage { if !bootstrap_lower_alnum(c) && c != '-' { return false; } }
    return true;
}
inline fn bootstrap_authenticate(
    values:          const u8[:][:],
    expected_id:     const u8[:],
    expected_secret: const u8[:],
    auth_usage:      bool,
    expires:         i64,
    now:             i64,
    extra_groups:    const u8[:],
    user_out:        u8[>..]&,
    groups_out:      u8[>..]&,
) -> i64 {
    if !bootstrap_id_valid(expected_id) || !bootstrap_secret_valid(expected_secret) || expires < 0 || now < 0 { return 3; }
    if extra_groups.len > 0 && !bootstrap_groups_valid(extra_groups) { return 3; }
    var tok = str("");
    let rc = extract(values, tok);
    if rc != 0 { return rc; }
    var id:  u8[..6]  = "";
    var sec: u8[..16] = "";
    if !bootstrap_token_parse(tok, id, sec) { return 2; }
    var diff: u8 = 0;
    for i in 6 { diff |= id[i] ^ expected_id[i]; }
    for i in 16 { diff |= sec[i] ^ expected_secret[i]; }
    if diff != 0 { return 3; }
    if !auth_usage { return 5; }
    if expires > 0 && now >= expires { return 4; }
    user_out.clear();
    user_out.append("system:bootstrap:");
    user_out.append(id);
    groups_out.clear();
    groups_out.append("system:bootstrappers");
    if extra_groups.len > 0 {
        groups_out.push(',');
        groups_out.append(extra_groups);
    }
    return 0;
}
