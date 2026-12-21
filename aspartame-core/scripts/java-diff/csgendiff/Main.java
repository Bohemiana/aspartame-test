// 字节级对齐校验：Java CodeGen vs Go csgen
//
// 用法（需要 JDK；在 Windows 或任何有 javac/java 的机器上跑）：
//
//	bash aspartame-core/scripts/verify-csgen-vs-java.sh
//
// 脚本会把 aspartame-gui 里的 AspxCodeGen/AshxCodeGen/AsmxCodeGen/CsSourceEncoder
// 编进临时目录，和 Go 侧同样的输出做 diff。任何差异（空格/换行/转义）都会导致
// ASPX/ASHX/ASMX 的隧道模板字符串改写失败，所以这个 diff 必须为空。
package csgendiff

import java.util.LinkedHashMap;
import java.util.Map;

import com.Aspartame.service.generator.AspxCodeGen;
import com.Aspartame.service.generator.AshxCodeGen;
import com.Aspartame.service.generator.AsmxCodeGen;
import com.Aspartame.service.generator.CsSourceEncoder;

public class Main {
    public static void main(String[] args) {
        Map<String, String> out = new LinkedHashMap<>();
        out.put("aspx.whoami", AspxCodeGen.whoami());
        out.put("aspx.hostname", AspxCodeGen.hostname());
        out.put("aspx.sysinfo", AspxCodeGen.sysinfo());
        out.put("aspx.testOk", AspxCodeGen.testOk());
        out.put("aspx.exec", AspxCodeGen.exec("cmd.exe", "/c whoami"));
        out.put("aspx.ls", AspxCodeGen.ls("C:\\inetpub"));
        out.put("aspx.drives", AspxCodeGen.drives());
        out.put("aspx.stat", AspxCodeGen.stat("C:\\a.txt"));
        out.put("aspx.readBase64Partial", AspxCodeGen.readBase64Partial("C:\\a.bin", 65536));
        out.put("aspx.writeBase64", AspxCodeGen.writeBase64("C:\\a.bin", "AAEC"));
        out.put("ashx.whoami", AshxCodeGen.whoami());
        out.put("ashx.sysinfo", AshxCodeGen.sysinfo());
        out.put("ashx.testOk", AshxCodeGen.testOk());
        out.put("ashx.exec", AshxCodeGen.exec("cmd.exe", "/c whoami"));
        out.put("asmx.whoami", AsmxCodeGen.whoami());
        out.put("asmx.sysinfo", AsmxCodeGen.sysinfo());
        out.put("cs.none", CsSourceEncoder.encode("class R {}", "None"));
        out.put("cs.base64", CsSourceEncoder.encode("class R {}", "Base64"));
        out.put("cs.rot13", CsSourceEncoder.encode("class R { void f(){ } }", "ROT13"));
        out.put("cs.xor", CsSourceEncoder.encode("class R {}", "XOR"));
        out.put("cs.base58", CsSourceEncoder.encode("class R {}", "Base58"));
        out.put("cs.ascii", CsSourceEncoder.encode("class R {}", "ASCII"));

        for (Map.Entry<String, String> e : out.entrySet()) {
            System.out.println("=== " + e.getKey() + " ===");
            System.out.print(e.getValue());
        }
    }
}
