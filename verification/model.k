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
}
