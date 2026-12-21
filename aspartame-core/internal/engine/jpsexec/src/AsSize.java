import java.util.concurrent.*;
public class AsSize implements Callable<String>{
String[] A;
public AsSize(String[] A){this.A=A;}
public String call(){
try{
return String.valueOf(new java.io.File(A[0]).length());
}catch(Throwable t){return "-1";}
}
}
