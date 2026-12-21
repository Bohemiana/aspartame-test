import java.util.concurrent.*;
public class AsRead implements Callable<String>{
static final String B64="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
String[] A;
public AsRead(String[] A){this.A=A;}
static String b64e(byte[] d){
StringBuilder o=new StringBuilder(((d.length+2)/3)*4);
for(int i=0;i<d.length;i+=3){
int b0=d[i]&255,b1=i+1<d.length?d[i+1]&255:0,b2=i+2<d.length?d[i+2]&255:0;
o.append(B64.charAt(b0>>2)).append(B64.charAt(((b0&3)<<4)|(b1>>4)));
o.append(i+1<d.length?B64.charAt(((b1&15)<<2)|(b2>>6)):'=');
o.append(i+2<d.length?B64.charAt(b2&63):'=');
}
return o.toString();
}
public String call(){
try{
String p=A[0];
long off=A.length>1?Long.parseLong(A[1]):0L;
long len=A.length>2?Long.parseLong(A[2]):0L;
if(len>0){
java.io.RandomAccessFile raf=new java.io.RandomAccessFile(p,"r");
long fl=raf.length();
if(off>fl)off=fl;
int n=(int)Math.min(len,fl-off);
if(n<0)n=0;
byte[] buf=new byte[n];
raf.seek(off);
int read=0;
while(read<n){int r=raf.read(buf,read,n-read);if(r<0)break;read+=r;}
raf.close();
byte[] out=read==n?buf:java.util.Arrays.copyOf(buf,read);
return b64e(out);
}
java.io.File f=new java.io.File(p);
long fl=f.length();
if(fl>Integer.MAX_VALUE)return "ERR:READ:file too large";
byte[] all=new byte[(int)fl];
java.io.FileInputStream in=new java.io.FileInputStream(f);
try{int read=0;while(read<all.length){int r=in.read(all,read,all.length-read);if(r<0)break;read+=r;}}
finally{in.close();}
return b64e(all);
}catch(Throwable t){return "ERR:READ:"+t;}
}
}
