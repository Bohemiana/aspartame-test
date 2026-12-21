import java.util.concurrent.*;
public class AsWs implements Callable<String>{
public String W;
String[] A;
public AsWs(String[] A){this.A=A;}
public String call(){
try{
String d=W;
if(d!=null&&d.length()>0){
java.io.File f=new java.io.File(d);
if(f.isFile()&&f.getParent()!=null)d=f.getParent();
return "DIR:"+d+"\nDBG:";
}
return "DIR:"+System.getProperty("user.dir")+"\nDBG:";
}catch(Throwable t){return "DIR:\nDBG:"+t;}
}
}
