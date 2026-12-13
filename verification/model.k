import std;
import identity_bearer from "..";
fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}
fn main() {
    let values = ["Bearer a", "BEARER  a", "Bearer b", "Bearer a=+", "Basic a", "Bearer a\r\n", "Bearer =", "Bearer a,b"]; let times = [9, 10, 19, 20]; var k = 0;
    for a in 8 { for b in 4 { for c in 4 { for d in 2 {
        let g = identity_bearer::Grant { identity_bearer::fingerprint("a"), if c == 1 { "" } else { "reader" }, 10, 20, c == 2 }; let grants = [g, g]; let headers = [values[a], values[a]];
        var sub = str("old"); let rc = identity_bearer::authorize(headers[..d + 1], grants[..if c == 3 { 2 } else { 1 }], times[b], sub);
        let want = a < 2 && (b == 1 || b == 2) && c == 0 && d == 0;
        law(k, want, rc == 0, sub == (if want { "reader" } else { "old" })); k += 1;
    } } } }

    // 64 observations: bootstrap_token_parse & bootstrap_secret_name.
    let ids = ["abcdef", "012345", "abcde", "ABCDEF", "abc-ef", "abcdefg", "a1b2c3", "999999"];
    let secs = ["0123456789abcdef", "abcdefghijklmnop", "short", "0123456789ABCDEF", "0123456789abcde!", "0123456789abcdef0", "zzzzzzzzzzzzzzzz", "0000000000000000"];
    for ii in 8 { for si in 8 {
        let tok = str(ids[ii], ".", secs[si]);
        var id_out:  u8[..6]  = "keepid";
        var sec_out: u8[..16] = "keepsecret123456";
        let ok = identity_bearer::bootstrap_token_parse(tok, id_out, sec_out);
        let id_good = ii == 0 || ii == 1 || ii == 6 || ii == 7;
        let sec_good = si == 0 || si == 1 || si == 6 || si == 7;
        let want = id_good && sec_good;
        var sname = str("keep");
        let name_ok = identity_bearer::bootstrap_secret_name(ids[ii], sname);
        let post = (name_ok == id_good) && (if want { id_out[..] == ids[ii] && sec_out[..] == secs[si] } else { id_out[..] == "keepid" && sec_out[..] == "keepsecret123456" });
        law(k, want, ok, post); k += 1;
    } }

    // 64 observations: bootstrap_groups_valid (including privilege escalation rejection).
    let g1 = [
        "system:bootstrappers:k3s:default-node-token",
        "system:bootstrappers:worker",
        "system:masters",
        "system:bootstrappers:",
        "system:bootstrappers:Bad",
        "system:bootstrappers:a::b",
        "system:serviceaccounts:kube-system",
        "",
    ];
    let g2 = [
        "",
        "system:bootstrappers:extra",
        "system:bootstrappers:worker",
        "system:masters",
        "system:bootstrappers:k3s:a-1",
        "system:bootstrappers:-bad",
        "system:authenticated",
        "system:bootstrappers:ok_2",
    ];
    for a in 8 { for b in 8 {
        let csv = if b == 0 { str(g1[a]) } else { str(g1[a], ",", g2[b]) };
        let g1_ok = a < 2;
        let g2_ok = b == 0 || b == 1 || b == 2 || b == 4 || b == 7;
        let dup = a == 1 && b == 2;
        let want = g1_ok && g2_ok && !dup;
        let got = identity_bearer::bootstrap_groups_valid(csv);
        law(k, want, got, csv.len == (if b == 0 { g1[a].len } else { g1[a].len + 1 + g2[b].len })); k += 1;
    } }

    // 64 observations: bootstrap_authenticate across secret match, usage, expiry, and extra groups.
    let hdrs = ["Bearer abcdef.0123456789abcdef", "Bearer abcdef.0123456789abcde0", "Bearer bad.token", "Basic abcdef.0123456789abcdef"];
    let exps = [0, 100, 101, 50]; // now=100: 0=never, 100=expired, 101=valid, 50=expired
    let extras = ["", "system:bootstrappers:k3s:default-node-token", "system:masters", "system:bootstrappers:a"];
    for hi in 4 { for ui in 2 { for ei in 4 { for gi in 2 {
        let eg = if gi == 0 { extras[0] } else if hi == 0 && ei == 0 { extras[2] } else { extras[1] };
        let arr = [hdrs[hi]];
        var user = str("keepu"); var grps = str("keepg");
        let rc = identity_bearer::bootstrap_authenticate(arr, "abcdef", "0123456789abcdef", ui == 1, exps[ei], 100, eg, user, grps);
        let eg_ok = !(gi == 1 && hi == 0 && ei == 0);
        let want = hi == 0 && ui == 1 && (ei == 0 || ei == 2) && eg_ok;
        let post = if want {
            user[..] == "system:bootstrap:abcdef" && (if eg.len == 0 { grps[..] == "system:bootstrappers" } else { grps[..] == str("system:bootstrappers,", eg)[..] })
        } else {
            user[..] == "keepu" && grps[..] == "keepg"
        };
        law(k, want, rc == 0, post); k += 1;
    } } } }
}
