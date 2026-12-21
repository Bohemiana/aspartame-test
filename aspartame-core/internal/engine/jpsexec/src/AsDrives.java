import java.util.concurrent.*;
public class AsDrives implements Callable<String>{
String[] A;
public AsDrives(String[] A){this.A=A;}
public String call(){
StringBuilder sb=new StringBuilder();
try{
java.io.File[] roots=java.io.File.listRoots();
if(roots!=null){
for(java.io.File r:roots)sb.append(r.getPath()).append("|directory|4096|0|rwx|unknown|unknown\n");
}
}catch(Throwable t){}
return sb.toString();
}
}
