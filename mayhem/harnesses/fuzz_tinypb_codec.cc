// TinyPB frame decoding, the way tinyrpc::TcpConnection::execute() runs it on bytes read from a
// socket (the server side for requests, the RPC client side for replies): decode TinyPbStructs one
// after another until decode fails, and re-encode each decoded frame, as the dispatcher does when
// it replies with the same msg_req and service name.
// Logging stays off: InitConfig() is never called, so gRpcLogger is null and every *Log is a no-op.
#include <stddef.h>
#include <stdint.h>
#include "tinyrpc/net/tcp/tcp_buffer.h"
#include "tinyrpc/net/tinypb/tinypb_codec.h"
#include "tinyrpc/net/tinypb/tinypb_data.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > (1 << 20)) return -1;  // TcpBuffer::writeToBuffer takes an int size
  tinyrpc::TcpBuffer in(128);
  in.writeToBuffer(reinterpret_cast<const char*>(data), static_cast<int>(size));
  tinyrpc::TinyPbCodeC codec;
  tinyrpc::TcpBuffer out(128);
  while (in.readAble() > 0) {
    int before = in.readAble();
    tinyrpc::TinyPbStruct pb;
    codec.decode(&in, &pb);
    if (!pb.decode_succ) break;
    codec.encode(&out, &pb);
    if (in.readAble() >= before) break;
  }
  return 0;
}
