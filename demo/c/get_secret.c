/* NezhaVault C 极简读取示例（调用 nezha-admin，零依赖，无 shell 注入）。
 * 编译与用法：cc -O2 demo/c/get_secret.c -o /tmp/nz && /tmp/nz testing.1 [--raw]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int get_secret(const char *key, char *buf, size_t cap, size_t *out_len) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        const char *bin = getenv("NEZHA_ADMIN_BIN");
        if (!bin || !bin[0]) bin = "nezha-admin";
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        execlp(bin, bin, "get", key, "--raw", (char *)NULL);
        _exit(127);
    }
    close(pfd[1]);
    size_t got = 0;
    ssize_t r;
    while (got + 1 < cap && (r = read(pfd[0], buf + got, cap - 1 - got)) > 0) got += (size_t)r;
    close(pfd[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    buf[got] = '\0';
    *out_len = got;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

int main(int argc, char **argv) {
    int raw = 0;
    const char *key = "testing";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--raw") == 0) raw = 1;
        else if (argv[i][0] != '-') key = argv[i];
    }
    char val[4097];
    size_t n = 0;
    if (get_secret(key, val, sizeof(val), &n) != 0) {
        fprintf(stderr, "[c] error: nezha-admin failed\n");
        return 1;
    }
    if (raw) fwrite(val, 1, n, stdout);
    else printf("[c] %s = %.*s\n", key, (int)n, val);
    return 0;
}
