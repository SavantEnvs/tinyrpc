// HTTP request decoding, the way tinyrpc::TcpConnection::execute() runs it on bytes read from a
// client socket: decode HttpRequests from the read buffer one after another, and encode a response
// for each one decoded (what HttpDispacther/HttpServlet do with it), until decode fails.
// Logging stays off: InitConfig() is never called, so gRpcLogger is null and every *Log is a no-op.
#include <stddef.h>
#include <stdint.h>
#include <string>
#include "tinyrpc/net/tcp/tcp_buffer.h"
#include "tinyrpc/net/http/http_codec.h"
#include "tinyrpc/net/http/http_define.h"
#include "tinyrpc/net/http/http_request.h"
#include "tinyrpc/net/http/http_response.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > (1 << 20)) return -1;  // TcpBuffer::writeToBuffer takes an int size
  tinyrpc::TcpBuffer in(128);
  in.writeToBuffer(reinterpret_cast<const char*>(data), static_cast<int>(size));
  tinyrpc::HttpCodeC codec;
  tinyrpc::TcpBuffer out(128);
  // TcpConnection::execute() loops while readAble() > 0. HttpCodeC::decode can report success
  // without consuming anything (a buffer that ends right after the request line), which makes that
  // loop spin forever; here the loop also stops when a decode consumed nothing.
  while (in.readAble() > 0) {
    int before = in.readAble();
    tinyrpc::HttpRequest req;
    codec.decode(&in, &req);
    if (!req.decode_succ) break;
    tinyrpc::HttpResponse resp;
    resp.m_response_version = req.m_request_version;
    resp.m_response_code = tinyrpc::HTTP_OK;
    resp.m_response_info = tinyrpc::httpCodeToString(tinyrpc::HTTP_OK);
    resp.m_response_body = req.m_request_path + "?" + req.m_request_query + "\n" + req.m_request_body;
    for (const auto& kv : req.m_query_maps) resp.m_response_body += kv.first + "=" + kv.second + "\n";
    resp.m_response_header.m_maps["Content-Type"] = req.m_requeset_header.getValue("Content-Type");
    resp.m_response_header.m_maps["Content-Length"] = std::to_string(resp.m_response_body.length());
    codec.encode(&out, &resp);
    if (in.readAble() >= before) break;
  }
  return 0;
}
