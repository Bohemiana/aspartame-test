import java.util.concurrent.*;
public class AsZip implements Callable<String>{
String[] A;
public AsZip(String[] A){this.A=A;}
public String call(){
try{
java.io.File dst=new java.io.File(A[1]);
java.io.File par=dst.getParentFile();
if(par!=null)par.mkdirs();
java.io.File src=new java.io.File(A[0]);
java.util.zip.ZipOutputStream zos=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(dst));
try{
if(src.isDirectory())zp(src,src,zos);
else put(src,src.getName(),zos);
}finally{try{zos.close();}catch(Exception e){}}
return "OK";
}catch(Throwable t){return "ERR:"+t;}
}
static void zp(java.io.File root,java.io.File dir,java.util.zip.ZipOutputStream zos){
java.io.File[] c=dir.listFiles();
if(c==null)return;
for(int i=0;i<c.length;i++){
java.io.File f=c[i];
String rel=f.getAbsolutePath().substring(root.getAbsolutePath().length()+1).replace('\\','/');
try{
if(f.isDirectory()){
zos.putNextEntry(new java.util.zip.ZipEntry(rel+"/"));
zos.closeEntry();
zp(root,f,zos);
}else{
put(f,rel,zos);
}
}catch(Exception e){}
}
}
static void put(java.io.File f,String name,java.util.zip.ZipOutputStream zos)throws Exception{
zos.putNextEntry(new java.util.zip.ZipEntry(name));
java.io.FileInputStream in=new java.io.FileInputStream(f);
try{
byte[] b=new byte[65536];int n;
while((n=in.read(b))>0)zos.write(b,0,n);
}finally{in.close();}
zos.closeEntry();
}
}
