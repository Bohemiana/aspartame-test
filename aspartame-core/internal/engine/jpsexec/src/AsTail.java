import java.util.concurrent.*;
public class AsTail implements Callable<String>{
static final String B64="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
String[] A;
public AsTail(String[] A){this.A=A;}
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
long max=A.length>1?Long.parseLong(A[1]):262144L;
java.io.RandomAccessFile raf=new java.io.RandomAccessFile(A[0],"r");
long len=raf.length();
long start=len>max?len-max:0L;
int n=(int)(len-start);
byte[] buf=new byte[n];
raf.seek(start);
int read=0;
while(read<n){int r=raf.read(buf,read,n-read);if(r<0)break;read+=r;}
raf.close();
byte[] out=read==n?buf:java.util.Arrays.copyOf(buf,read);
return b64e(out);
}catch(Throwable t){return "ERR:READ:"+t;}
}
}
