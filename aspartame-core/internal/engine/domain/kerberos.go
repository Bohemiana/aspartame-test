package domain

// KerberosEnumCommand 枚举域内 Kerberos 攻击面：
//   - DOMAIN|  当前域 DN
//   - SPN|     有 SPN 的账号（Kerberoasting 目标）
//   - ASREP|   无需预认证的账号（AS-REP Roasting 目标）
func KerberosEnumCommand() string {
	return psCommandPrefix +
		`$ErrorActionPreference='SilentlyContinue';` +
		`$d=[adsisearcher]'(objectClass=domain)';$one=$d.FindOne();if($one){'DOMAIN|'+$one.Properties.distinguishedname};` +
		`$s=[adsisearcher]'(servicePrincipalName=*)';$s.PageSize=200;foreach($x in $s.FindAll()){$n=$x.Properties.samaccountname;if($n){'SPN|'+$n}};` +
		`$a=[adsisearcher]'(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))';$a.PageSize=200;foreach($x in $a.FindAll()){$n=$x.Properties.samaccountname;if($n){'ASREP|'+$n}}"`
}
