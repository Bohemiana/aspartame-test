import java.util.concurrent.*;
public class AsChmod implements Callable<String>{
String[] A;
public AsChmod(String[] A){this.A=A;}
public String call(){
try{
String m=A.length>1?A[1]:"755";
if(m.length()<3)return "FAIL: bad mode";
int o=Character.digit(m.charAt(0),8),g=Character.digit(m.charAt(1),8),u=Character.digit(m.charAt(2),8);
if(o<0||g<0||u<0)return "FAIL: bad mode";
java.io.File f=new java.io.File(A[0]);
bits(f,o,g|u);
return "OK";
}catch(Exception e){return "FAIL: "+e.getMessage();}
}
// Java 6 没有 POSIX 权限 API，只能区分 owner / everyone 两档，组权限并入 everyone。
static void bits(java.io.File f,int own,int all){
if((all&4)!=0)f.setReadable(true,false);else if((own&4)!=0)f.setReadable(true,true);else f.setReadable(false,false);
if((all&2)!=0)f.setWritable(true,false);else if((own&2)!=0)f.setWritable(true,true);else f.setWritable(false,false);
if((all&1)!=0)f.setExecutable(true,false);else if((own&1)!=0)f.setExecutable(true,true);else f.setExecutable(false,false);
}
}
