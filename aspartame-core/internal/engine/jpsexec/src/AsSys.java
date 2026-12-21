import java.util.concurrent.*;
public class AsSys implements Callable<String>{
String[] A;
public AsSys(String[] A){this.A=A;}
public String call(){
StringBuilder sb=new StringBuilder();
try{
sb.append("===SYSINFO_START===\n");
String osn=System.getProperty("os.name");
if(osn!=null&&osn.toLowerCase(java.util.Locale.ENGLISH).indexOf("windows")>=0){
// Windows：与 ASP/.NET 口径一致，直接回显 systeminfo。
try{
Process p=Runtime.getRuntime().exec(new String[]{"cmd","/c","systeminfo"});
p.getOutputStream().close();
java.io.BufferedReader br=new java.io.BufferedReader(new java.io.InputStreamReader(p.getInputStream()));
String l;while((l=br.readLine())!=null)sb.append(l).append('\n');
p.waitFor();
java.io.BufferedReader er=new java.io.BufferedReader(new java.io.InputStreamReader(p.getErrorStream()));
while((l=er.readLine())!=null)sb.append("[STDERR]").append(l).append('\n');
}catch(Throwable e){sb.append("ERR:").append(e).append('\n');}
}else{
sb.append("OS Name: ").append(System.getProperty("os.name")).append('\n');
sb.append("OS Version: ").append(System.getProperty("os.version")).append('\n');
sb.append("OS Arch: ").append(System.getProperty("os.arch")).append('\n');
sb.append("Host Name: ").append(java.net.InetAddress.getLocalHost().getHostName()).append('\n');
sb.append("IP Address: ").append(java.net.InetAddress.getLocalHost().getHostAddress()).append('\n');
sb.append("User: ").append(System.getProperty("user.name")).append('\n');
sb.append("User Dir: ").append(System.getProperty("user.dir")).append('\n');
sb.append("Java Version: ").append(System.getProperty("java.version")).append('\n');
sb.append("Java Vendor: ").append(System.getProperty("java.vendor")).append('\n');
sb.append("Java Home: ").append(System.getProperty("java.home")).append('\n');
String cb=System.getProperty("catalina.base");
if(cb!=null)sb.append("Catalina Base: ").append(cb).append('\n');
Runtime rt=Runtime.getRuntime();
sb.append("Memory: max=").append(rt.maxMemory()>>20).append("MB total=").append(rt.totalMemory()>>20).append("MB free=").append(rt.freeMemory()>>20).append("MB\n");
}
sb.append("===SYSINFO_END===\n");
}catch(Throwable t){sb.append("ERR:").append(t);}
return sb.toString();
}
}
