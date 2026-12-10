// An FTP control-connection session, the way tinyrpc::TcpConnection::execute() and FtpDispatcher
// run it on bytes read from a client: decode FtpCommands from the read buffer one after another
// (Telnet IAC stripping, command split and lookup), hand each to an FtpHandler and encode its
// response, until decode fails or QUIT.
//
// The FtpHandler is rooted at a fresh scratch directory per input (under $TMPDIR, holding one file
// and one sub-directory so the path commands have something to act on) and the directory is removed
// afterwards, so each input's result depends only on that input.
//
// Commands are allow-listed: everything the handler serves goes through, except
//  - LIST/NLST/RETR/STOR/APPE: FtpDispatcher serves them on a separate data socket it accepts or
//    connects (coroutine hooks, real network); they are not handler commands;
//  - PASV: opens and binds a listening TCP socket;
//  - RNFR: accepts a source path anywhere on the file system (it checks only that it exists, not
//    that it is under the root), so RNFR+RNTO could move the fuzzer's own files into the scratch
//    root, which is then deleted. Without RNFR, RNTO answers "503 RNFR required first".
// Logging stays off: InitConfig() is never called, so gRpcLogger is null and every *Log is a no-op.
#include <ftw.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#include "tinyrpc/net/tcp/tcp_buffer.h"
#include "tinyrpc/net/ftp/ftp_codec.h"
#include "tinyrpc/net/ftp/ftp_define.h"
#include "tinyrpc/net/ftp/ftp_handler.h"

static int rm_entry(const char* path, const struct stat*, int, struct FTW*) {
  remove(path);
  return 0;
}

static bool skipped(tinyrpc::FtpCommandType t) {
  switch (t) {
    case tinyrpc::LIST: case tinyrpc::NLST: case tinyrpc::RETR: case tinyrpc::STOR:
    case tinyrpc::APPE: case tinyrpc::PASV: case tinyrpc::RNFR:
      return true;
    default:
      return false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > (1 << 20)) return -1;  // TcpBuffer::writeToBuffer takes an int size
  const char* tmpdir = getenv("TMPDIR");
  std::string tmpl = std::string(tmpdir && *tmpdir ? tmpdir : "/tmp") + "/tinyrpc_ftp_XXXXXX";
  if (!mkdtemp(&tmpl[0])) abort();
  char* real_root = realpath(tmpl.c_str(), nullptr);
  if (!real_root) abort();
  std::string root(real_root);
  free(real_root);
  mkdir((root + "/pub").c_str(), 0755);
  if (FILE* f = fopen((root + "/readme.txt").c_str(), "w")) {
    fputs("tinyrpc ftp fuzz\n", f);
    fclose(f);
  }

  {
    tinyrpc::TcpBuffer in(128);
    in.writeToBuffer(reinterpret_cast<const char*>(data), static_cast<int>(size));
    tinyrpc::FtpCodeC codec;
    tinyrpc::FtpHandler handler(root);
    tinyrpc::TcpBuffer out(128);
    while (in.readAble() > 0) {
      int before = in.readAble();
      tinyrpc::FtpCommand cmd;
      codec.decode(&in, &cmd);
      if (!cmd.decode_succ) break;
      if (!skipped(cmd.m_type)) {
        tinyrpc::FtpResponse::ptr resp = handler.handleCommand(&cmd);
        if (resp) codec.encode(&out, resp.get());
      }
      if (cmd.m_type == tinyrpc::QUIT) break;
      if (in.readAble() >= before) break;
    }
  }

  nftw(root.c_str(), rm_entry, 16, FTW_DEPTH | FTW_PHYS);
  return 0;
}
