import java.util.concurrent.*;
public class AsMove implements Callable<String>{
String[] A;
public AsMove(String[] A){this.A=A;}
public String call(){
try{
java.io.File src=new java.io.File(A[0]);
java.io.File dst=new java.io.File(A[1]);
java.io.File par=dst.getParentFile();
if(par!=null)par.mkdirs();
if(dst.exists()){
java.io.File[] c=dst.listFiles();
if(c!=null&&c.length>0)return "ERR:move failed: target directory not empty";
rm(dst);
}
if(!src.renameTo(dst))return "ERR:move failed";
return "OK";
}catch(Throwable t){return "ERR:"+t;}
}
static void rm(java.io.File f){
java.io.File[] c=f.listFiles();
if(c!=null){for(int i=0;i<c.length;i++)rm(c[i]);}
f.delete();
}
}
