import java.util.concurrent.*;
public class AsMkdir implements Callable<String>{
String[] A;
public AsMkdir(String[] A){this.A=A;}
public String call(){
try{
java.io.File d=new java.io.File(A[0]);
d.mkdirs();
return d.exists()?"OK":"FAIL";
}catch(Throwable t){return "ERR:"+t;}
}
}
