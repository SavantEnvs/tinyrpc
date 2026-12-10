// Stand-in for a header upstream never committed: tinyrpc/net/tcp/tcp_connection.cc includes
// "tinyrpc/net/redis/redis_data.h" and names RedisCommand, but the redis directory is absent from
// the tree, so HEAD does not compile without it. This declares only what tcp_connection.cc uses.
#ifndef MAYHEM_STUB_TINYRPC_NET_REDIS_REDIS_DATA_H
#define MAYHEM_STUB_TINYRPC_NET_REDIS_REDIS_DATA_H
#include "tinyrpc/net/abstract_data.h"
namespace tinyrpc {
class RedisCommand : public AbstractData {};
}
#endif
