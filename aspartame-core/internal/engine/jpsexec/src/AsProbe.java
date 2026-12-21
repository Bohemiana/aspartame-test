import java.util.concurrent.*;
public class AsProbe implements Callable<String>{
String[] A;
public AsProbe(String[] A){this.A=A;}
public String call(){
try{
String u=System.getProperty("user.name");
String d=System.getenv("USERDOMAIN");
String user=(d==null||d.length()==0)?u:d+"\\"+u;
return "ASPARTAME_TEST_OK|"+System.getProperty("os.name")+"|"+java.net.InetAddress.getLocalHost().getHostName()+"|"+user+"|"+System.getProperty("java.version")+"|"+java.net.InetAddress.getLocalHost().getHostAddress()+"\n";
}catch(Throwable t){return "ERR:"+t;}
}
}
