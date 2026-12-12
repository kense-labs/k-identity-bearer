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
    var out = str("prior"); let values = ["Bearer abc", "Bearer def"]; assert(identity_bearer::extract(values, out) == 1 && out == "prior"); assert(identity_bearer::bearer_diagnostic(5) == "revoked"); print("E2E OK");
}
