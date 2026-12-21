import java.util.concurrent.*;
public class AsDb implements Callable<String>{
String[] A;
public AsDb(String[] A){this.A=A;}
public String call(){
String TYPE=A[0],HOST=A[1];int PORT=Integer.parseInt(A[2]);String DB=A[3],USER=A[4],PASS=A[5];
boolean SID="1".equals(A[6]);String ACTION=A[7],SQL=A[8];int MAX=Integer.parseInt(A[9]);
String OUT="";
java.sql.Connection C=null;String DRIVER="";
try{
if(TYPE.equals("mysql")){
String URL="jdbc:mysql://"+HOST+":"+PORT+"/"+DB+"?useSSL=false&allowPublicKeyRetrieval=true&characterEncoding=UTF-8&connectTimeout=10000&socketTimeout=30000";
String[] D=new String[]{"com.mysql.cj.jdbc.Driver","com.mysql.jdbc.Driver","org.mariadb.jdbc.Driver"};
String[] U=new String[]{URL,URL,"jdbc:mariadb://"+HOST+":"+PORT+"/"+DB+"?useSSL=false&connectTimeout=10000"};
Throwable LAST=null;boolean LOADED=false;
for(int i=0;i<D.length&&C==null;i++){
try{Class.forName(D[i]);LOADED=true;C=java.sql.DriverManager.getConnection(U[i],USER,PASS);DRIVER="JDBC("+D[i]+")";}
catch(Throwable T){LAST=T;}
}
if(C==null)throw new Exception((LOADED?"连接失败: ":"未找到 MySQL JDBC 驱动: ")+String.valueOf(LAST));
}else if(TYPE.equals("postgresql")){
Class.forName("org.postgresql.Driver");
C=java.sql.DriverManager.getConnection("jdbc:postgresql://"+HOST+":"+PORT+"/"+(DB.equals("")?"postgres":DB)+"?connectTimeout=10&socketTimeout=30",USER,PASS);
DRIVER="JDBC(org.postgresql.Driver)";
}else if(TYPE.equals("sqlserver")){
Class.forName("com.microsoft.sqlserver.jdbc.SQLServerDriver");
String URL="jdbc:sqlserver://"+HOST+":"+PORT+";encrypt=false;trustServerCertificate=true;loginTimeout=10";
if(!DB.equals(""))URL=URL+";databaseName="+DB;
C=java.sql.DriverManager.getConnection(URL,USER,PASS);
DRIVER="JDBC(mssql-jdbc)";
}else if(TYPE.equals("oracle")){
Class.forName("oracle.jdbc.OracleDriver");
String URL=SID?("jdbc:oracle:thin:@"+HOST+":"+PORT+":"+DB):("jdbc:oracle:thin:@//"+HOST+":"+PORT+"/"+DB);
C=java.sql.DriverManager.getConnection(URL,USER,PASS);
DRIVER="JDBC(oracle thin)";
}else if(TYPE.equals("sqlite")){
Class.forName("org.sqlite.JDBC");
C=java.sql.DriverManager.getConnection("jdbc:sqlite:"+DB);
DRIVER="JDBC(sqlite-jdbc)";
}else{
throw new Exception("不支持的数据库类型: "+TYPE);
}
java.sql.DriverManager.setLoginTimeout(10);
if(ACTION.equals("test")){
String VER="";
try{
java.sql.Statement ST=C.createStatement();
try{
java.sql.ResultSet RS=ST.executeQuery(SQL);
if(RS.next()){String V=RS.getString(1);if(V!=null)VER=V;}
RS.close();
}catch(Throwable IGN){}
ST.close();
}catch(Throwable IGN2){}
OUT="{\"success\":true,\"message\":\"连接成功\",\"driver\":\""+esc(DRIVER)+"\",\"version\":\""+esc(VER)+"\"}";
}else{
java.sql.Statement ST=C.createStatement();
if(ACTION.equals("exec")){
int N=ST.executeUpdate(SQL);
OUT="{\"success\":true,\"isResultSet\":false,\"updateCount\":"+N+"}";
}else{
if(MAX>0)ST.setMaxRows(MAX+1);
boolean HAS=ST.execute(SQL);
if(HAS){
java.sql.ResultSet RS=ST.getResultSet();
java.sql.ResultSetMetaData MD=RS.getMetaData();
int N=MD.getColumnCount();
StringBuilder SB=new StringBuilder("{\"success\":true,\"isResultSet\":true,\"columns\":[");
for(int i=1;i<=N;i++){if(i>1)SB.append(',');SB.append('"').append(esc(MD.getColumnLabel(i))).append('"');}
SB.append("],\"rows\":[");
int CNT=0;boolean TR=false;
while(RS.next()){
if(MAX>0&&CNT>=MAX){TR=true;break;}
if(CNT>0)SB.append(',');
SB.append('[');
for(int i=1;i<=N;i++){
if(i>1)SB.append(',');
String V=RS.getString(i);
if(V==null||RS.wasNull())SB.append("null");
else{
if(V.length()>2000)V=V.substring(0,2000)+"...";
SB.append('"').append(esc(V)).append('"');
}
}
SB.append(']');
CNT++;
}
SB.append("],\"rowCount\":").append(CNT);
if(TR)SB.append(",\"truncated\":true");
SB.append('}');
OUT=SB.toString();
RS.close();
}else{
int N=ST.getUpdateCount();
OUT="{\"success\":true,\"isResultSet\":false,\"updateCount\":"+N+"}";
}
}
ST.close();
}
}catch(Throwable E){
OUT="{\"success\":false,\"message\":\""+esc(String.valueOf(E))+"\"}";
}finally{
if(C!=null)try{C.close();}catch(Throwable X){}
}
byte[] ub;
try{ub=OUT.getBytes("UTF-8");}catch(java.io.UnsupportedEncodingException ue){ub=OUT.getBytes();}
return "ASPARTAME_DB_BEGIN"+b64e(ub)+"ASPARTAME_DB_END";
}
static final String B64="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
static String esc(String s){
return s.replace("\\","\\\\").replace("\"","\\\"").replace("\r","\\r").replace("\n","\\n").replace("\t","\\t");
}
}
