import java.util.concurrent.*;
public class AsStat implements Callable<String>{
  String[] A;
  public AsStat(String[] A){this.A=A;}
  public String call(){
    try{
      java.io.File f=new java.io.File(A[0]);
      if(!f.exists())return "EXISTS:NO";
      StringBuilder sb=new StringBuilder();
      boolean isDir=f.isDirectory();
      sb.append("NAME=").append(f.getName()).append('\n');
      sb.append("PATH=").append(f.getAbsolutePath()).append('\n');
      sb.append("SIZE=").append(isDir?0L:f.length()).append('\n');
      sb.append("ISDIR=").append(isDir).append('\n');
      // Java 6 没有访问时间/创建时间 API，ATIME/CTIME 回退为 MTIME（与 ASP 实现一致）。
      String mt=iso(f.lastModified());
      sb.append("ATIME=").append(mt).append('\n');
      sb.append("MTIME=").append(mt).append('\n');
      sb.append("CTIME=").append(mt).append('\n');
      sb.append("MODE=unknown\n");
      // A[1]="0" 时只取基础属性；大文件哈希由用户显式触发，避免打开属性弹窗就读整个文件。
      boolean doHash=A.length<2||!"0".equals(A[1]);
      if(!isDir&&doHash){
        java.security.MessageDigest md5=java.security.MessageDigest.getInstance("MD5");
        java.security.MessageDigest sha1=java.security.MessageDigest.getInstance("SHA-1");
        byte[] buf=new byte[65536];
        java.io.InputStream in=new java.io.FileInputStream(f);
        try{
          int n;
          while((n=in.read(buf))>0){
            md5.update(buf,0,n);
            sha1.update(buf,0,n);
          }
        }finally{in.close();}
        sb.append("MD5=").append(hex(md5.digest())).append('\n');
        sb.append("SHA1=").append(hex(sha1.digest())).append('\n');
      }
      return sb.toString();
    }catch(Throwable t){return "ERR:"+t;}
  }
  static String iso(long ms){
    java.text.SimpleDateFormat d=new java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'");
    d.setTimeZone(java.util.TimeZone.getTimeZone("UTC"));
    return d.format(new java.util.Date(ms));
  }
  static String hex(byte[] h){
    StringBuilder x=new StringBuilder(h.length*2);
    for(int i=0;i<h.length;i++){
      int v=h[i]&0xff;
      if(v<16)x.append('0');
      x.append(Integer.toHexString(v));
    }
    return x.toString();
  }
}
