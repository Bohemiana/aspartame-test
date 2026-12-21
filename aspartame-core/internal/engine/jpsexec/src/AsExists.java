import java.util.concurrent.*;
public class AsExists implements Callable<String>{
String[] A;
public AsExists(String[] A){this.A=A;}
public String call(){
try{
return new java.io.File(A[0]).exists()?"OK":"FAIL";
}catch(Throwable t){return "FAIL";}
}
}
