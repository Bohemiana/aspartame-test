import java.util.concurrent.*;
public class AsCopy implements Callable<String>{
String[] A;
public AsCopy(String[] A){this.A=A;}
public String call(){
try{
int[] err={0};
cp(new java.io.File(A[0]),new java.io.File(A[1]),err);
return err[0]==0?"OK":"FAIL:copy errors="+err[0];
}catch(Throwable t){return "ERR:"+t;}
}
static void cp(java.io.File s,java.io.File d,int[] err){
try{
if(s.isDirectory()){
d.mkdirs();
java.io.File[] c=s.listFiles();
if(c!=null){for(int i=0;i<c.length;i++)cp(c[i],new java.io.File(d,c[i].getName()),err);}
}else{
java.io.File par=d.getParentFile();
if(par!=null)par.mkdirs();
java.io.FileInputStream in=new java.io.FileInputStream(s);
try{
java.io.FileOutputStream out=new java.io.FileOutputStream(d);
try{
byte[] b=new byte[65536];int n;
while((n=in.read(b))>0)out.write(b,0,n);
}finally{out.close();}
}finally{in.close();}
}
}catch(Exception e){err[0]++;}
}
}
