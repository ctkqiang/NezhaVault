// NezhaVault Java 极简读取示例（调用 nezha-admin，零依赖）。
// 用法：java demo/java/GetSecret.java testing | testing.1 [--raw]

import java.nio.charset.StandardCharsets;

public class GetSecret {
    public static String getSecret(String key) throws Exception {
        String bin = System.getenv("NEZHA_ADMIN_BIN");
        if (bin == null || bin.isEmpty()) bin = "nezha-admin";
        Process p = new ProcessBuilder(bin, "get", key, "--raw").start();
        byte[] out = p.getInputStream().readAllBytes();
        byte[] err = p.getErrorStream().readAllBytes();
        if (p.waitFor() != 0) {
            throw new RuntimeException(new String(err, StandardCharsets.UTF_8).trim());
        }
        return new String(out, StandardCharsets.UTF_8);
    }

    public static void main(String[] args) throws Exception {
        boolean raw = false;
        String key = "testing";
        for (String a : args) {
            if ("--raw".equals(a)) raw = true;
            else if (!a.startsWith("-")) key = a;
        }
        String val = getSecret(key);
        if (raw) System.out.print(val);
        else System.out.printf("[java] %s = %s%n", key, val);
    }
}
