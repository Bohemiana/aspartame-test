import java.util.concurrent.*;
public class AsRm implements Callable<String>{
String[] A;
public AsRm(String[] A){this.A=A;}
public String call(){
try{
java.io.File f=new java.io.File(A[0]);
if(A.length>1&&"1".equals(A[1])){
rm(f);
}else{
f.delete();
}
return f.exists()?"FAIL":"OK";
}catch(Throwable t){return "ERR:"+t;}
}
static void rm(java.io.File f){
java.io.File[] c=f.listFiles();
if(c!=null){for(int i=0;i<c.length;i++)rm(c[i]);}
f.delete();
}
}
