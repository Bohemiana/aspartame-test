import java.util.concurrent.*;
public class AsWrite implements Callable<String>{
static final String B64="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
String[] A;
public AsWrite(String[] A){this.A=A;}
static byte[] b64d(String s){
java.io.ByteArrayOutputStream o=new java.io.ByteArrayOutputStream(s.length()*3/4+3);
int buf=0,n=0;
for(int i=0;i<s.length();i++){
char ch=s.charAt(i);
if(ch=='=')break;
if(ch==' '||ch=='\r'||ch=='\n'||ch=='\t')continue;
int v=B64.indexOf(ch);
if(v<0)throw new IllegalArgumentException("bad base64");
buf=(buf<<6)|v;n+=6;
if(n>=8){n-=8;o.write((buf>>n)&255);}
}
return o.toByteArray();
}
public String call(){
try{
byte[] data=b64d(A[1]);
java.io.File f=new java.io.File(A[0]);
String m=A.length>2?A[2]:"t";
if("n".equals(m)){
if(f.exists())return "EXISTS";
java.io.FileOutputStream out=new java.io.FileOutputStream(f);
try{out.write(data);}finally{out.close();}
return "OK:"+f.length();
}
if("a".equals(m)){
java.io.FileOutputStream out=new java.io.FileOutputStream(f,true);
try{out.write(data);}finally{out.close();}
return "OK:"+f.length();
}
java.io.FileOutputStream out=new java.io.FileOutputStream(f,false);
try{out.write(data);}finally{out.close();}
return "OK:"+f.length();
}catch(Throwable t){return "ERR:"+t;}
}
}
