import javax.tools.*;
import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * 常驻 Java 编译器。stdin/stdout 用大端长度帧通信：
 *   请求：int32 length + UTF-8 Java 源码
 *   响应：int32 status(0=成功,1=失败) + int32 length + 数据
 *
 * 只输出协议帧到 stdout；编译诊断走 stderr 或错误帧。
 */
public class AspartameJavacDaemon {
    private static JavaCompiler compiler;
    private static String classpath;

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: AspartameJavacDaemon <stub-classes-dir>");
            System.exit(2);
        }
        classpath = args[0];
        Locale.setDefault(Locale.ENGLISH);
        compiler = ToolProvider.getSystemJavaCompiler();

        DataInputStream in = new DataInputStream(new BufferedInputStream(System.in));
        DataOutputStream out = new DataOutputStream(new BufferedOutputStream(System.out));
        while (true) {
            int n;
            try {
                n = in.readInt();
            } catch (EOFException eof) {
                return;
            }
            if (n < 0 || n > 16 * 1024 * 1024) {
                writeError(out, "bad source length: " + n);
                return;
            }
            byte[] buf = new byte[n];
            in.readFully(buf);
            String source = new String(buf, StandardCharsets.UTF_8);
            try {
                byte[] cls = compile(source);
                out.writeInt(0);
                out.writeInt(cls.length);
                out.write(cls);
            } catch (Throwable t) {
                writeError(out, String.valueOf(t));
            }
            out.flush();
        }
    }

    private static void writeError(DataOutputStream out, String msg) throws IOException {
        byte[] b = msg.getBytes(StandardCharsets.UTF_8);
        out.writeInt(1);
        out.writeInt(b.length);
        out.write(b);
        out.flush();
    }

    private static byte[] compile(String source) throws Exception {
        if (compiler == null) {
            throw new Exception("ToolProvider.getSystemJavaCompiler() == null；请用 JDK 的 java 启动（不是 JRE）");
        }
        final Map<String, Out> outputs = new HashMap<String, Out>();
        StandardJavaFileManager standard = compiler.getStandardFileManager(null, Locale.ENGLISH, StandardCharsets.UTF_8);
        JavaFileManager fm = new ForwardingJavaFileManager<StandardJavaFileManager>(standard) {
            @Override
            public JavaFileObject getJavaFileForOutput(Location location, String className,
                                                       JavaFileObject.Kind kind, FileObject sibling) {
                Out o = new Out(className);
                outputs.put(className, o);
                return o;
            }
        };
        List<String> opts = Arrays.asList(
                "-source", "8",
                "-target", "8",
                "-encoding", "UTF-8",
                "-proc:none",
                "-classpath", classpath
        );
        StringWriter err = new StringWriter();
        JavaFileObject src = new Src(source);
        JavaCompiler.CompilationTask task = compiler.getTask(
                err, fm, null, opts, null, Arrays.asList(src));
        boolean ok = task.call();
        try {
            fm.close();
        } catch (Exception ignore) {
        }
        if (!ok) {
            String msg = err.toString().trim();
            throw new Exception(msg.isEmpty() ? "javac failed" : msg);
        }
        Out out = outputs.get("AspartameEval");
        if (out == null) {
            throw new Exception("AspartameEval class not generated");
        }
        return out.bytes();
    }

    private static final class Src extends SimpleJavaFileObject {
        private final String code;

        Src(String code) {
            super(URI.create("string:///AspartameEval.java"), Kind.SOURCE);
            this.code = code;
        }

        @Override
        public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            return code;
        }
    }

    private static final class Out extends SimpleJavaFileObject {
        private final ByteArrayOutputStream baos = new ByteArrayOutputStream();

        Out(String name) {
            super(URI.create("mem:///" + name.replace('.', '/') + Kind.CLASS.extension), Kind.CLASS);
        }

        @Override
        public OutputStream openOutputStream() {
            return baos;
        }

        byte[] bytes() {
            return baos.toByteArray();
        }
    }
}
