package domain

// 攻击面查询命令：委派、企业 CA、Exchange/ADCS 自动发现。
//
// 与 domain.go 的取舍一致：每条命令只做一次 DirectorySearcher 查询（约 0.5s），
// 不在目标端落地文件；输出为 KEY=value 行或 EXCHANGE|/ADCS| 前缀行，由上层解析。

const psCommandPrefix = `powershell -NoProfile -Command "`

// DelegationSurfaceCommand 单条查询委派面、MachineAccountQuota、域 SID/功能级别
// 与域控清单（OS/版本）。域控信息用于在成员服务器上判断 MS14-068/NoPac/
// Certifried 的 DC 侧前置条件，仍然只有一次 LDAP 查询。
func DelegationSurfaceCommand() string {
	return psCommandPrefix +
		`$ErrorActionPreference='SilentlyContinue';` +
		`$f='(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*)(&(objectClass=domainDNS)(ms-DS-MachineAccountQuota=*))(userAccountControl:1.2.840.113556.1.4.803:=8192))';` +
		`$s=New-Object System.DirectoryServices.DirectorySearcher;` +
		`$s.Filter=$f;$s.SearchScope='Subtree';$s.PageSize=500;` +
		`foreach($n in 'name','distinguishedName','objectClass','userAccountControl','msDS-AllowedToDelegateTo','msDS-AllowedToActOnBehalfOfOtherIdentity','ms-DS-MachineAccountQuota','dNSHostName','operatingSystem','operatingSystemVersion','objectSid','msDS-Behavior-Version'){$s.PropertiesToLoad.Add($n)|Out-Null};` +
		`foreach($r in $s.FindAll()){` +
		`$p=$r.Properties;$oc=($p['objectClass'] -join ',');` +
		`if($oc -like '*domainDNS*'){` +
		`$sid='';if($p['objectSid']){try{$sid=(New-Object System.Security.Principal.SecurityIdentifier($p['objectSid'][0],0)).Value}catch{}};` +
		`'MAQ='+($p['ms-DS-MachineAccountQuota'] -join ',')+';DOMAIN='+($p['name'] -join ',')+';DOMAIN_SID='+$sid+';LEVEL='+($p['msDS-Behavior-Version'] -join ',')` +
		`}else{` +
		`$uac=0;if($p['userAccountControl']){$uac=[int]$p['userAccountControl'][0]};` +
		`$line='NAME='+($p['name'] -join ',')+';DN='+($p['distinguishedName'] -join ',');` +
		`if(($uac -band 524288) -ne 0){$line=$line+';UNCONSTRAINED=1'};` +
		`if(($uac -band 16777216) -ne 0){$line=$line+';PROTOCOL_TRANSITION=1'};` +
		`if(($uac -band 8192) -ne 0){$line=$line+';SERVER_TRUST=1'};` +
		`if($p['dNSHostName']){$line=$line+';DNS='+($p['dNSHostName'] -join ',')};` +
		`if($p['operatingSystem']){$line=$line+';OS='+($p['operatingSystem'] -join ',')};` +
		`if($p['operatingSystemVersion']){$line=$line+';VERSION='+($p['operatingSystemVersion'] -join ',')};` +
		`if($p['msDS-AllowedToDelegateTo']){$line=$line+';DELEGATE_TO='+($p['msDS-AllowedToDelegateTo'] -join ',')};` +
		`if($p['msDS-AllowedToActOnBehalfOfOtherIdentity']){$line=$line+';RBCD=SET'};` +
		`$line` +
		`}}"`
}

// EnterpriseCACommand 单条查询企业 CA（pKIEnrollmentService）与证书模板
// （pKICertificateTemplate），供 ESC1–ESC8 / Certifried 暴露面判断。
func EnterpriseCACommand() string {
	return psCommandPrefix +
		`$ErrorActionPreference='SilentlyContinue';` +
		`$cfg=([ADSI]'LDAP://RootDSE').Properties['configurationNamingContext'][0];` +
		`$s=New-Object System.DirectoryServices.DirectorySearcher;` +
		`$s.SearchRoot=[ADSI]('LDAP://CN=Public Key Services,CN=Services,'+$cfg);` +
		`$s.Filter='(|(objectClass=pKIEnrollmentService)(objectClass=pKICertificateTemplate))';` +
		`$s.SearchScope='Subtree';$s.PageSize=500;` +
		`foreach($n in 'name','dNSHostName','objectClass','certificateTemplates','pKICertificateTemplate','flags','msPKI-Certificate-Name-Flag','msPKI-Enrollment-Flag','msPKI-RA-Signature','msPKI-Template-Schema-Version','pKIExtendedKeyUsage','msPKI-Certificate-Application-Policy'){$s.PropertiesToLoad.Add($n)|Out-Null};` +
		`foreach($r in $s.FindAll()){` +
		`$p=$r.Properties;$oc=($p['objectClass'] -join ',');` +
		`if($oc -like '*pKIEnrollmentService*'){` +
		`'CA='+($p['name'] -join ',')+';HOST='+($p['dNSHostName'] -join ',')+';FLAGS='+($p['flags'] -join ',')+';TEMPLATES='+($p['certificateTemplates'] -join ',')` +
		`}else{` +
		`'TEMPLATE='+($p['name'] -join ',')+';NAME_FLAG='+($p['msPKI-Certificate-Name-Flag'] -join ',')+';ENROLL_FLAG='+($p['msPKI-Enrollment-Flag'] -join ',')+';RA_SIGNATURE='+($p['msPKI-RA-Signature'] -join ',')+';SCHEMA='+($p['msPKI-Template-Schema-Version'] -join ',')+';EKU='+($p['pKIExtendedKeyUsage'] -join ',')+';APP_POLICY='+($p['msPKI-Certificate-Application-Policy'] -join ',')` +
		`}}"`
}

// AttackSurfaceDiscoveryCommand 单条查询配置分区，发现：
//   - Exchange Autodiscover SCP（keywords=ms-Exch-AutoDiscover-Service，取 serviceBindingInformation）
//   - 企业 CA（pKIEnrollmentService，取 name + dNSHostName）
//
// 每个 CA 主机 / Exchange 绑定单独一行，避免把多个值拼进一行后解析歧义：
//
//	ADCS|<CA name>|<dNSHostName>
//	EXCHANGE|<serviceBindingInformation>|<dNSHostName>|<cn>
func AttackSurfaceDiscoveryCommand() string {
	return psCommandPrefix +
		`$ErrorActionPreference='SilentlyContinue';` +
		`$cfg=([ADSI]'LDAP://RootDSE').Properties['configurationNamingContext'][0];` +
		`$s=New-Object System.DirectoryServices.DirectorySearcher;` +
		`$s.SearchRoot=[ADSI]('LDAP://'+$cfg);` +
		`$s.Filter='(|(keywords=ms-Exch-AutoDiscover-Service)(objectClass=pKIEnrollmentService))';` +
		`$s.SearchScope='Subtree';$s.PageSize=500;` +
		`foreach($n in 'name','cn','dNSHostName','keywords','serviceBindingInformation'){$s.PropertiesToLoad.Add($n)|Out-Null};` +
		`foreach($r in $s.FindAll()){` +
		`$p=$r.Properties;$oc=($p['objectClass'] -join ',');` +
		`if($oc -like '*pKIEnrollmentService*'){` +
		`$cn=($p['name'] -join ',');foreach($h in $p['dNSHostName']){if($h){'ADCS|'+$cn+'|'+$h}}` +
		`}else{` +
		`$host=($p['dNSHostName'] -join ',');$cn=($p['cn'] -join ',');foreach($b in $p['serviceBindingInformation']){if($b){'EXCHANGE|'+$b+'|'+$host+'|'+$cn}}` +
		`}}"`
}
