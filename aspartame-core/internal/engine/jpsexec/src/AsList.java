import java.util.concurrent.*;
public class AsList implements Callable<String>{
String[] A;
public AsList(String[] A){this.A=A;}
public String call(){
StringBuilder sb=new StringBuilder();
try{
java.io.File dir=new java.io.File(A[0]);
java.io.File[] files=dir.listFiles();
if(files!=null){
for(int i=0;i<files.length;i++){
java.io.File f=files[i];
String name=f.getName();
String type=f.isDirectory()?"directory":"file";
long size=f.isDirectory()?4096:f.length();
long mtime=f.lastModified()/1000;
String perms="unknown";
try{perms=(f.canRead()?"r":"-")+(f.canWrite()?"w":"-")+(f.canExecute()?"x":"-");}catch(Exception ex){}
sb.append(name).append('|').append(type).append('|').append(size).append('|').append(mtime).append('|').append(perms).append("|unknown|unknown\n");
}
}else{
sb.append("ERROR|DIRECTORY_LIST_FAILED:").append(dir.getAbsolutePath()).append('\n');
}
}catch(Throwable t){sb.append("ERROR|DIRECTORY_LIST_FAILED:").append(A[0]).append('\n');}
return sb.toString();
}
}
