import std;
import identity_bearer from "..";
import net;
fn main() {
    var grant = identity_bearer::Grant { identity_bearer::fingerprint("local.v1_A~+/=="), "system:serviceaccount:default:reader", 10, 20, false };
    let l = net::listen_tcp("127.0.0.1", 0); assert(l > 0); defer net::close(l);
    for i in 5 {
        let fd = net::connect_tcp("127.0.0.1", net::local_port(l), 1000); let peer = net::accept(l, 1000); assert(fd > 0 && peer > 0 && net::set_timeout(peer, 1000, 1000) && net::set_timeout(fd, 1000, 1000)); defer net::close(fd); defer net::close(peer);
        assert(net::write_all(fd, "GET /who HTTP/1.1\r\nAuthorization: bEARer  local.v1_A~+/==\r\n\r\n"));
        var buf = str(""); while find(buf, "\r\n\r\n") < 0 { assert(net::read(peer, buf, 32) > 0); }
        let fields = split(buf, "\r\n"); let values = [fields[1][15..]]; grant.revoked = i == 2;
        var sub = str("prior"); let grants = [grant]; let times = [10, 20, 15, 9, 19]; let expected = [0, 4, 5, 4, 0];
        let rc = identity_bearer::authorize(values, grants, times[i], sub); assert(rc == expected[i] && sub == (if rc == 0 { grant.subject[..] } else { "prior" }));
        assert(net::write_all(peer, if rc == 0 { "HTTP/1.1 200 OK\r\n\r\n" } else { "HTTP/1.1 401 Unauthorized\r\n\r\n" })); var reply = str(""); while reply.len < 12 { assert(net::read(fd, reply, 32) > 0); } assert(starts_with(reply, if rc == 0 { "HTTP/1.1 200" } else { "HTTP/1.1 401" }));
    }
    var out = str("prior"); let values = ["Bearer abc", "Bearer def"]; assert(identity_bearer::extract(values, out) == 1 && out == "prior"); assert(identity_bearer::bearer_diagnostic(5) == "revoked");

    // Bootstrap token generation, parsing, group prefix enforcement, and authentication.
    var gen_id: u8[..6] = ""; var gen_sec: u8[..16] = ""; var gen_full = str("");
    assert(identity_bearer::bootstrap_token_generate(gen_id, gen_sec, gen_full));
    assert(gen_full.len == 23 && gen_full[6] == '.');
    var pid: u8[..6] = ""; var psec: u8[..16] = "";
    assert(identity_bearer::bootstrap_token_parse(gen_full, pid, psec) && pid[..] == gen_id[..] && psec[..] == gen_sec[..]);
    var sname = str("");
    assert(identity_bearer::bootstrap_secret_name(gen_id, sname) && sname[..] == str("bootstrap-token-", gen_id)[..]);
    assert(identity_bearer::bootstrap_groups_valid("system:bootstrappers:k3s:default-node-token"));
    assert(!identity_bearer::bootstrap_groups_valid("system:masters"));
    var user = str("keep"); var groups = str("keep");
    let hdr = str("Bearer ", gen_full);
    let h_arr = [hdr[..]];
    assert(identity_bearer::bootstrap_authenticate(h_arr, gen_id, gen_sec, true, 1000, 999, "system:bootstrappers:k3s:default-node-token", user, groups) == 0);
    assert(user[..] == str("system:bootstrap:", gen_id)[..] && groups[..] == "system:bootstrappers,system:bootstrappers:k3s:default-node-token");
    assert(identity_bearer::bootstrap_authenticate(h_arr, gen_id, gen_sec, true, 1000, 1000, "", user, groups) == 4);
    assert(identity_bearer::bootstrap_authenticate(h_arr, gen_id, gen_sec, false, 0, 100, "", user, groups) == 5);
    var long_tok = str(""); for i in 120 { long_tok.push(97); }
    let fp = identity_bearer::fingerprint(long_tok); assert(fp.len == 32);
    print("E2E OK");
}
