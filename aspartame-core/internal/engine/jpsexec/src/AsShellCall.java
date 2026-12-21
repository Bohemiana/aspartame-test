import java.lang.management.ManagementFactory;
import java.util.concurrent.Callable;
import javax.management.MBeanServer;
import javax.management.ObjectName;

/** 后续请求的轻量入口：只通过 JMX 调用已注册的 AsShellMgr，不携带管理器 class。 */
public class AsShellCall implements Callable<String> {
    private final String[] A;

    public AsShellCall(String[] A) {
        this.A = A;
    }

    public String call() {
        try {
            MBeanServer m = ManagementFactory.getPlatformMBeanServer();
            ObjectName n = new ObjectName("aspartame:type=JSPPersistShell");
            if (!m.isRegistered(n)) return "ASPS:ERR:NOMGR";
            Object r = m.invoke(n, "exec", new Object[]{A}, new String[]{"[Ljava.lang.String;"});
            return String.valueOf(r);
        } catch (Throwable t) {
            return "ASPS:ERR:JMX:" + t.getClass().getSimpleName();
        }
    }
}
