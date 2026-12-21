package memshell

// 编译期 servlet 桩：只在本地 javac 编译内存马宿主类时使用。
// 目标 Tomcat 运行时提供真实类；方法 JVM 描述符必须与真实 API 一致
// （例如 getInputStream() 必须返回 ServletInputStream，不能写成 InputStream）。
var compileStubs = map[string]string{
	"javax/servlet/Servlet.java": `package javax.servlet;
public interface Servlet {}`,

	"javax/servlet/ServletException.java": `package javax.servlet;
public class ServletException extends Exception {
    public ServletException() { super(); }
    public ServletException(String m) { super(m); }
    public ServletException(String m, Throwable t) { super(m, t); }
}`,

	"javax/servlet/ServletInputStream.java": `package javax.servlet;
public abstract class ServletInputStream extends java.io.InputStream {}`,

	"javax/servlet/ServletOutputStream.java": `package javax.servlet;
public abstract class ServletOutputStream extends java.io.OutputStream {}`,

	"javax/servlet/ServletRequest.java": `package javax.servlet;
public interface ServletRequest {
    ServletInputStream getInputStream() throws java.io.IOException;
    String getParameter(String name);
}`,

	"javax/servlet/ServletResponse.java": `package javax.servlet;
public interface ServletResponse {
    void setContentType(String type);
}`,

	"javax/servlet/Filter.java": `package javax.servlet;
public interface Filter {
    void init(FilterConfig filterConfig) throws ServletException;
    void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws java.io.IOException, ServletException;
    void destroy();
}`,

	"javax/servlet/FilterChain.java": `package javax.servlet;
public interface FilterChain {
    void doFilter(ServletRequest request, ServletResponse response) throws java.io.IOException, ServletException;
}`,

	"javax/servlet/FilterConfig.java": `package javax.servlet;
public interface FilterConfig {}`,

	"javax/servlet/ServletConfig.java": `package javax.servlet;
public interface ServletConfig {}`,

	"javax/servlet/ServletContext.java": `package javax.servlet;
public interface ServletContext {}`,

	"javax/servlet/http/HttpSession.java": `package javax.servlet.http;
public interface HttpSession {}`,

	"javax/servlet/http/HttpServletRequest.java": `package javax.servlet.http;
public interface HttpServletRequest extends javax.servlet.ServletRequest {
    HttpSession getSession(boolean create);
    HttpSession getSession();
    javax.servlet.ServletContext getServletContext();
}`,

	"javax/servlet/http/HttpServletResponse.java": `package javax.servlet.http;
public interface HttpServletResponse extends javax.servlet.ServletResponse {
    void setStatus(int sc);
    void setHeader(String name, String value);
    boolean isCommitted();
    javax.servlet.ServletOutputStream getOutputStream() throws java.io.IOException;
}`,

	"javax/servlet/jsp/JspWriter.java": `package javax.servlet.jsp;
public abstract class JspWriter {}`,

	"javax/servlet/jsp/PageContext.java": `package javax.servlet.jsp;
public abstract class PageContext {
    public abstract JspWriter getOut();
    public abstract Exception getException();
    public abstract Object getPage();
    public abstract javax.servlet.ServletRequest getRequest();
    public abstract javax.servlet.ServletResponse getResponse();
    public abstract javax.servlet.ServletConfig getServletConfig();
    public abstract javax.servlet.ServletContext getServletContext();
    public abstract javax.servlet.http.HttpSession getSession();
    public abstract void handlePageException(Exception e) throws java.io.IOException, javax.servlet.ServletException;
    public abstract void handlePageException(Throwable t) throws java.io.IOException, javax.servlet.ServletException;
    public abstract void include(String page) throws javax.servlet.ServletException, java.io.IOException;
    public abstract void include(String page, boolean flush) throws javax.servlet.ServletException, java.io.IOException;
    public abstract void forward(String page) throws javax.servlet.ServletException, java.io.IOException;
    public abstract void forward(String page, boolean flush) throws javax.servlet.ServletException, java.io.IOException;
    public abstract void initialize(javax.servlet.Servlet servlet, javax.servlet.ServletRequest req,
        javax.servlet.ServletResponse resp, String errorPageURL, boolean needsSession, int bufferSize,
        boolean autoFlush) throws java.io.IOException, javax.servlet.ServletException;
    public abstract void release();
}`,
}
