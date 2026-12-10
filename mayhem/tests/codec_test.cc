// Known-answer tests for tinyrpc's three wire codecs (HTTP, TinyPB, FTP) and the FTP command
// handler. Upstream ships no test suite (testcases/ are example servers needing a config file and
// sockets), so this exercises the same public classes the fuzz targets reach and asserts exact
// decoded fields and encoded bytes. Prints one "ok"/"FAIL" line per check and a final
// "RESULT passed=<n> failed=<m>" line that mayhem/test.sh parses.
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#include "tinyrpc/net/tcp/tcp_buffer.h"
#include "tinyrpc/net/http/http_codec.h"
#include "tinyrpc/net/http/http_define.h"
#include "tinyrpc/net/http/http_request.h"
#include "tinyrpc/net/http/http_response.h"
#include "tinyrpc/net/tinypb/tinypb_codec.h"
#include "tinyrpc/net/tinypb/tinypb_data.h"
#include "tinyrpc/net/ftp/ftp_codec.h"
#include "tinyrpc/net/ftp/ftp_define.h"
#include "tinyrpc/net/ftp/ftp_handler.h"

using namespace tinyrpc;

static int g_pass = 0, g_fail = 0;
#define CHECK(name, cond)                                         \
  do {                                                            \
    if (cond) { ++g_pass; printf("ok   %s\n", name); }           \
    else { ++g_fail; printf("FAIL %s  (%s:%d)\n", name, __FILE__, __LINE__); } \
  } while (0)

static std::string drain(TcpBuffer& b) { return b.getBufferString(); }

static void test_http() {
  {
    std::string s = "GET /query?id=7&name=bob HTTP/1.1\r\nHost:example.org\r\nAccept:*/*\r\n\r\n";
    TcpBuffer in(16);
    in.writeToBuffer(s.data(), s.size());
    HttpCodeC c;
    HttpRequest r;
    c.decode(&in, &r);
    CHECK("http.get.decode_succ", r.decode_succ);
    CHECK("http.get.method", r.m_request_method == GET);
    CHECK("http.get.version", r.m_request_version == "HTTP/1.1");
    CHECK("http.get.path", r.m_request_path == "/query");
    CHECK("http.get.query", r.m_request_query == "id=7&name=bob");
    CHECK("http.get.query_map", r.m_query_maps.size() == 2 && r.m_query_maps["id"] == "7" && r.m_query_maps["name"] == "bob");
    CHECK("http.get.header", r.m_requeset_header.m_maps["Host"] == "example.org" && r.m_requeset_header.m_maps["Accept"] == "*/*");
    CHECK("http.get.consumed", in.readAble() == 0);
  }
  {
    std::string s = "post http://h.example/api/echo?x=1 http/1.0\r\nContent-Length:5\r\n\r\nhelloEXTRA";
    TcpBuffer in(16);
    in.writeToBuffer(s.data(), s.size());
    HttpCodeC c;
    HttpRequest r;
    c.decode(&in, &r);
    CHECK("http.post.decode_succ", r.decode_succ);
    CHECK("http.post.method", r.m_request_method == POST);
    CHECK("http.post.version", r.m_request_version == "HTTP/1.0");
    CHECK("http.post.path_strips_scheme_host", r.m_request_path == "api/echo");
    CHECK("http.post.query", r.m_request_query == "x=1");
    CHECK("http.post.body", r.m_request_body == "hello");
    CHECK("http.post.leftover", drain(in) == "EXTRA");
  }
  {
    std::string s = "PUT / HTTP/1.1\r\n\r\n";
    TcpBuffer in(16);
    in.writeToBuffer(s.data(), s.size());
    HttpCodeC c;
    HttpRequest r;
    c.decode(&in, &r);
    CHECK("http.bad_method.rejected", !r.decode_succ);
  }
  {
    std::string s = "POST /a HTTP/1.1\r\nContent-Length:10\r\n\r\nshort";
    TcpBuffer in(16);
    in.writeToBuffer(s.data(), s.size());
    HttpCodeC c;
    HttpRequest r;
    c.decode(&in, &r);
    CHECK("http.incomplete_body.waits", !r.decode_succ && in.readAble() == (int)s.size());
  }
  {
    HttpCodeC c;
    HttpResponse resp;
    resp.m_response_version = "HTTP/1.1";
    resp.m_response_code = HTTP_NOTFOUND;
    resp.m_response_info = httpCodeToString(HTTP_NOTFOUND);
    resp.m_response_header.m_maps["Content-Length"] = "2";
    resp.m_response_body = "no";
    TcpBuffer out(8);
    c.encode(&out, &resp);
    CHECK("http.encode.succ", resp.encode_succ);
    CHECK("http.encode.bytes", drain(out) == "HTTP/1.1 404 Not Found\r\nContent-Length:2\r\n\r\nno");
  }
}

static void test_tinypb() {
  TinyPbCodeC c;
  TinyPbStruct s;
  s.msg_req = "12345678901234567890";
  s.service_full_name = "QueryService.query_name";
  s.err_code = 7;
  s.err_info = "oops";
  s.pb_data = std::string("\x08\x96\x01", 3);
  TcpBuffer out(8);
  c.encode(&out, &s);
  std::string wire = drain(out);
  int expect_len = 26 + 20 + 23 + 4 + 3;
  CHECK("tinypb.encode.succ", s.encode_succ);
  CHECK("tinypb.encode.length", (int)wire.size() == expect_len && s.pk_len == expect_len);
  CHECK("tinypb.encode.framing", wire.size() > 5 && wire[0] == 0x02 && wire.back() == 0x03);
  CHECK("tinypb.encode.pk_len_be", wire.size() > 5 && (unsigned char)wire[4] == expect_len && wire[1] == 0 && wire[2] == 0 && wire[3] == 0);

  TcpBuffer in(8);
  in.writeToBuffer(wire.data(), wire.size());
  TinyPbStruct d;
  c.decode(&in, &d);
  CHECK("tinypb.decode.succ", d.decode_succ);
  CHECK("tinypb.decode.msg_req", d.msg_req == s.msg_req && d.msg_req_len == 20);
  CHECK("tinypb.decode.service", d.service_full_name == s.service_full_name && d.service_name_len == 23);
  CHECK("tinypb.decode.err", d.err_code == 7 && d.err_info == "oops" && d.err_info_len == 4);
  CHECK("tinypb.decode.pb_data", d.pb_data == s.pb_data);
  CHECK("tinypb.decode.consumed", in.readAble() == 0);

  // Bytes before the start marker are skipped when locating the frame.
  TcpBuffer junk(8);
  std::string pre = "zz";
  junk.writeToBuffer(pre.data(), pre.size());
  junk.writeToBuffer(wire.data(), wire.size());
  TinyPbStruct j;
  c.decode(&junk, &j);
  CHECK("tinypb.decode.after_junk", j.decode_succ && j.service_full_name == s.service_full_name && j.pb_data == s.pb_data);

  TcpBuffer partial(8);
  partial.writeToBuffer(wire.data(), wire.size() - 1);
  TinyPbStruct p;
  c.decode(&partial, &p);
  CHECK("tinypb.decode.partial_waits", !p.decode_succ && partial.readAble() == (int)wire.size() - 1);
}

static int rm_entry(const char* path, const struct stat*, int, struct FTW*) { remove(path); return 0; }

static FtpResponse::ptr run(FtpHandler& h, FtpCodeC& c, const std::string& line, std::string* wire) {
  TcpBuffer in(8);
  in.writeToBuffer(line.data(), line.size());
  FtpCommand cmd;
  c.decode(&in, &cmd);
  if (!cmd.decode_succ) return nullptr;
  FtpResponse::ptr r = h.handleCommand(&cmd);
  TcpBuffer out(8);
  c.encode(&out, r.get());
  if (wire) *wire = drain(out);
  return r;
}

static void test_ftp() {
  FtpCodeC c;
  {
    std::string s = std::string("\xff\xfb\x01") + "user Alice\r\nPWD\r\n";
    TcpBuffer in(8);
    in.writeToBuffer(s.data(), s.size());
    FtpCommand cmd;
    c.decode(&in, &cmd);
    CHECK("ftp.decode.iac_stripped", cmd.decode_succ && cmd.m_type == USER && cmd.m_cmd == "USER" && cmd.m_arg == "Alice");
    CHECK("ftp.decode.consumes_one_line", drain(in) == "PWD\r\n");
    FtpCommand cmd2;
    c.decode(&in, &cmd2);
    CHECK("ftp.decode.second", cmd2.decode_succ && cmd2.m_type == PWD && cmd2.m_arg.empty());
  }
  {
    std::string s = "XYZZY a b\r\n";
    TcpBuffer in(8);
    in.writeToBuffer(s.data(), s.size());
    FtpCommand cmd;
    c.decode(&in, &cmd);
    CHECK("ftp.decode.unknown", cmd.decode_succ && cmd.m_type == UNKNOWN && cmd.m_cmd == "XYZZY" && cmd.m_arg == "a b");
  }
  {
    FtpResponse::ptr r = FtpUtils::MakeMultiResponse(211, {"Features:", " SIZE", "End"});
    TcpBuffer out(8);
    c.encode(&out, r.get());
    CHECK("ftp.encode.multiline", drain(out) == "211-Features:\r\n211- SIZE\r\n211 End\r\n");
  }
  char tmpl[] = "/tmp/tinyrpc_ftp_test_XXXXXX";
  const char* td = getenv("TMPDIR");
  std::string t = std::string(td && *td ? td : "/tmp") + "/tinyrpc_ftp_test_XXXXXX";
  (void)tmpl;
  if (!mkdtemp(&t[0])) { CHECK("ftp.mkdtemp", false); return; }
  char* rr = realpath(t.c_str(), nullptr);
  std::string root(rr);
  free(rr);
  mkdir((root + "/pub").c_str(), 0755);
  FILE* f = fopen((root + "/readme.txt").c_str(), "w");
  fputs("0123456789", f);
  fclose(f);
  {
    FtpHandler h(root);
    std::string w;
    run(h, c, "PWD\r\n", &w);
    CHECK("ftp.handler.pwd_needs_login", w == "530 Not logged in\r\n");
    run(h, c, "USER alice\r\n", &w);
    CHECK("ftp.handler.user", w == "331 User alice OK. Password required\r\n");
    run(h, c, "PASS secret\r\n", &w);
    CHECK("ftp.handler.pass", w == "230 User alice logged in\r\n" && h.isLoggedIn());
    run(h, c, "SIZE readme.txt\r\n", &w);
    CHECK("ftp.handler.size", w == "213 10\r\n");
    run(h, c, "CWD pub\r\n", &w);
    CHECK("ftp.handler.cwd", w == "250 Directory changed to /pub\r\n");
    run(h, c, "PWD\r\n", &w);
    CHECK("ftp.handler.pwd", w == "257 \"/pub\" is the current directory\r\n");
    run(h, c, "CWD ../..\r\n", &w);
    CHECK("ftp.handler.cwd_escape_denied", w == "550 Permission denied\r\n");
    run(h, c, "CDUP\r\n", &w);
    CHECK("ftp.handler.cdup", w == "250 Directory changed to /\r\n");
    run(h, c, "PORT 127,0,0,1,4,1\r\n", &w);
    CHECK("ftp.handler.port", w == "200 PORT command successful\r\n");
    run(h, c, "DELE readme.txt\r\n", &w);
    struct stat st;
    CHECK("ftp.handler.dele", w == "250 File deleted\r\n" && stat((root + "/readme.txt").c_str(), &st) != 0);
    run(h, c, "RMD pub\r\n", &w);
    CHECK("ftp.handler.rmd", w == "250 Directory removed\r\n" && stat((root + "/pub").c_str(), &st) != 0);
    run(h, c, "HELP\r\n", &w);
    CHECK("ftp.handler.not_implemented", w == "502 Command not implemented: HELP\r\n");
  }
  nftw(root.c_str(), rm_entry, 16, FTW_DEPTH | FTW_PHYS);
}

int main() {
  test_http();
  test_tinypb();
  test_ftp();
  printf("RESULT passed=%d failed=%d\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
