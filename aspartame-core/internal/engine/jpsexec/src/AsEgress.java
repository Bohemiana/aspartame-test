import java.util.concurrent.*;
public class AsEgress implements Callable<String>{
String[] A;
public AsEgress(String[] A){this.A=A;}
public String call(){
StringBuilder sb=new StringBuilder();
sb.append("===EGRESS_START===\n");
sb.append("C|jdk-socket,dns,icmp\n");
String[] pp=A.length>0&&A[0].length()>0?A[0].split(","):new String[0];
for(String t:pp){
boolean isIp=t.matches("^\\d{1,3}(\\.\\d{1,3}){3}$");
boolean ok=false;String m="",ip="",dt="";
try{java.net.InetAddress ia=java.net.InetAddress.getByName(t);ip=ia.getHostAddress();if(!isIp)dt="DNS "+ip;}catch(Throwable e){if(!isIp)dt="DNS 失败";}
for(int port:new int[]{80,443}){if(ok)break;try{java.net.Socket s=new java.net.Socket();s.connect(new java.net.InetSocketAddress(t,port),1500);s.close();ok=true;m="tcp"+port;}catch(Throwable e){}}
if(!ok){try{java.net.InetAddress ia=java.net.InetAddress.getByName(t);if(ia.isReachable(1500)){ok=true;m="icmp";}else if(dt.equals(""))dt="icmp 失败";}catch(Throwable e){}}
sb.append("P|").append(t).append('|').append(isIp?"ip":"domain").append('|').append(ok?"1":"0").append('|').append(m).append('|').append(ip).append('|').append(dt.replaceAll("[|\\r\\n]"," ")).append('\n');
}
String[] dd=A.length>1&&A[1].length()>0?A[1].split(","):new String[0];
for(String d:dd){
boolean isIp=d.matches("^\\d{1,3}(\\.\\d{1,3}){3}$");
boolean ok=false;String ip="",dt="";
if(isIp){ok=true;ip=d;dt="IP 地址无需解析";}else{try{ip=java.net.InetAddress.getByName(d).getHostAddress();ok=true;}catch(Throwable e){dt="解析失败";}}
sb.append("D|").append(d).append('|').append(isIp?"ip":"domain").append('|').append(ok?"1":"0").append("|jdk-dns|").append(ip).append(' ').append(dt).append('\n');
}
sb.append("===EGRESS_END===\n");
return sb.toString();
}
}
