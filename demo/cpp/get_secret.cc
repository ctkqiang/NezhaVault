// NezhaVault C++17 极简读取示例（调用 nezha-admin，零依赖，无 shell 注入）。
// 编译与用法：c++ -std=c++17 -O2 demo/cpp/get_secret.cpp -o /tmp/nzpp && /tmp/nzpp testing.1 [--raw]

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

std::string get_secret(const std::string &key) {
    int pfd[2];
    if (::pipe(pfd) != 0) throw std::runtime_error("pipe failed");
    pid_t pid = ::fork();
    if (pid < 0) throw std::runtime_error("fork failed");
    if (pid == 0) {
        const char *bin = std::getenv("NEZHA_ADMIN_BIN");
        if (!bin || !bin[0]) bin = "nezha-admin";
        ::dup2(pfd[1], STDOUT_FILENO);
        ::close(pfd[0]);
        ::close(pfd[1]);
        ::execlp(bin, bin, "get", key.c_str(), "--raw", nullptr);
        ::_exit(127);
    }
    ::close(pfd[1]);
    std::string out;
    char buf[1024];
    ssize_t r;
    while ((r = ::read(pfd[0], buf, sizeof(buf))) > 0) out.append(buf, static_cast<size_t>(r));
    ::close(pfd[0]);
    int st = 0;
    ::waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) throw std::runtime_error("nezha-admin failed");
    return out;
}

int main(int argc, char **argv) {
    bool raw = false;
    std::string key = "testing";
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--raw") raw = true;
        else if (argv[i][0] != '-') key = argv[i];
    }
    try {
        std::string val = get_secret(key);
        if (raw) std::cout.write(val.data(), static_cast<std::streamsize>(val.size()));
        else std::cout << "[cpp] " << key << " = " << val << "\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "[cpp] error: " << e.what() << "\n";
        return 1;
    }
}
