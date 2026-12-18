#include "token.hpp"
#include <arpa/inet.h>
#include <atomic>
#include <iostream>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <thread>
#include <unistd.h>

atomic<bool> stopping{false};
struct FD {
  int fd;
  ~FD() { close(fd); }
};
void transfer(int fd, void *ptr, size_t n, bool sendData = false) {
  auto b = (B *)ptr;
  while (n) {
    if (stopping)
      throw Error("shutdown");
    auto r = sendData ? send(fd, b, n, MSG_NOSIGNAL) : recv(fd, b, n, 0);
    if (r <= 0)
      throw Error("connection closed");
    b += r;
    n -= r;
  }
}
Buffer field(int fd, U limit) {
  uint32_t n;
  transfer(fd, &n, 4);
  n = ntohl(n);
  if (n > limit)
    throw Error("size limit");
  Buffer b(n);
  if (!n)
    b.reserve(1);
  transfer(fd, b.data(), n);
  return b;
}
mutex logLock;
void worker(int server, Session &s) {
  pollfd event{server, POLLIN, 0};
  while (!stopping) {
    if (poll(&event, 1, 150) <= 0)
      continue;
    FD c{accept(server, nullptr, nullptr)};
    int fd = c.fd;
    if (fd < 0)
      continue;
    ucred cred{};
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) ||
        cred.uid != geteuid())
      continue;
    timeval timeout{3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    string op = "request";
    auto start = chrono::steady_clock::now();
    try {
      auto command = field(fd, 16), label = field(fd, 64),
           data = field(fd, 1048604), proof = field(fd, 512);
      if (!all_of(command.begin(), command.end(),
                  [](B b) { return isalnum(b); }))
        throw Error("invalid command");
      op.assign(command.begin(), command.end());
      auto result = s.run(op, string(label.begin(), label.end()), data, proof);
      B status = 0;
      transfer(fd, &status, 1, true);
      uint32_t size = htonl(result.size());
      transfer(fd, &size, 4, true);
      transfer(fd, result.data(), result.size(), true);
    } catch (exception &e) {
      string err = string("\1") + e.what();
      send(fd, err.data(), err.size(), MSG_NOSIGNAL);
      op += " failed";
    }
    lock_guard lock(logLock);
    cerr << op << " us="
         << chrono::duration_cast<chrono::microseconds>(
                chrono::steady_clock::now() - start)
                .count()
         << "\n";
  }
}
void login(Session &s) {
  Buffer pin(256);
  termios old{};
  bool tty = isatty(0);
  if (tty) {
    if (tcgetattr(0, &old))
      throw Error("terminal");
    auto silent = old;
    silent.c_lflag &= ~ECHO;
    if (tcsetattr(0, TCSAFLUSH, &silent))
      throw Error("terminal");
    cerr << "Token PIN? ";
  }
  U n = 0;
  while (n < pin.size() && read(0, &pin[n], 1) == 1 && pin[n] != '\n')
    ++n;
  if (tty) {
    tcsetattr(0, TCSANOW, &old);
    cerr << "\n";
  }
  if (!n || n == pin.size())
    throw Error("invalid PIN length");
  check(s.p->C_Login(s.h, CKU_USER, pin.data(), n));
}
int main(int argc, char **argv) try {
  int count = argc > 1 ? stoi(argv[1]) : 4;
  if (count < 1 || count > 32)
    throw Error("workers 1..32");
  Module m;
  m.select();
  Session auth(m);
  login(auth);
  vector<unique_ptr<Session>> pool;
  for (int i = 0; i < count; i++)
    pool.emplace_back(make_unique<Session>(m));
  umask(077);
  FD listener{socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0)};
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  strcpy(addr.sun_path, "KeyGuardian-hsm-bridge.sock");
  if (bind(listener.fd, (sockaddr *)&addr, sizeof(addr)))
    throw Error("cannot bind KeyGuardian-hsm-bridge.sock");
  struct Cleanup {
    ~Cleanup() { unlink("KeyGuardian-hsm-bridge.sock"); }
  } cleanup;
  if (listen(listener.fd, 32))
    throw Error("listen");
  signal(SIGINT, [](int) { stopping = true; });
  signal(SIGTERM, [](int) { stopping = true; });
  vector<thread> threads;
  try {
    for (auto &s : pool)
      threads.emplace_back(worker, listener.fd, ref(*s));
  } catch (...) {
    stopping = true;
    for (auto &t : threads)
      t.join();
    throw;
  }
  cerr << "ready\n";
  for (auto &t : threads)
    t.join();
  check(m.p->C_Logout(auth.h));
} catch (exception &e) {
  cerr << e.what() << "\n";
  return 1;
}
