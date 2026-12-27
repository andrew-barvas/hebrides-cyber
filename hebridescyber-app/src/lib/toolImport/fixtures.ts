// Made-up results in each tool's own layout, cut down to the parts that are read.
export const NESSUS = `<?xml version="1.0" ?>
<NessusClientData_v2><Report name="r">
<ReportHost name="192.0.2.10"><HostProperties>
<tag name="host-ip">192.0.2.10</tag><tag name="host-fqdn">Portal.Example.com</tag></HostProperties>
<ReportItem port="443" svc_name="www" protocol="tcp" severity="2" pluginID="104743" pluginName="TLS Version 1.0 Protocol Detection" pluginFamily="Service detection">
<cvss3_vector>CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N</cvss3_vector>
<synopsis>The remote service encrypts traffic using an older version of TLS.</synopsis>
<description>The service accepts TLS 1.0 &amp; weaker.</description>
<plugin_output>TLSv1 is enabled and password=Winter2026!</plugin_output>
<solution>Enable support for TLS 1.2 and 1.3.</solution></ReportItem>
<ReportItem port="8443" svc_name="www" protocol="tcp" severity="2" pluginID="104743" pluginName="TLS Version 1.0 Protocol Detection" pluginFamily="Service detection">
<description>The service accepts TLS 1.0 &amp; weaker.</description><solution>Enable support for TLS 1.2 and 1.3.</solution></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information" pluginFamily="Settings"><description>Scan details.</description><solution>n/a</solution></ReportItem>
<ReportItem port="0" protocol="tcp" severity="3" pluginID="1"><description>No name.</description></ReportItem>
</ReportHost>
<ReportHost name="other.example.net"><HostProperties/><ReportItem port="22" svc_name="ssh" protocol="tcp" severity="4" pluginID="7" pluginName="Something else"><description>x</description></ReportItem></ReportHost>
</Report></NessusClientData_v2>`;

export const BURP = `<?xml version="1.0"?>
<!DOCTYPE issues [
<!ELEMENT issues (issue*)>
<!ATTLIST issues burpVersion CDATA "">
<!ELEMENT issue (serialNumber, type, name)>
]>
<issues burpVersion="2026.1" exportTime="Sun Dec 27 10:00:00 GMT 2026">
<issue><serialNumber>1</serialNumber><type>2097920</type><name><![CDATA[Cross-site scripting (reflected)]]></name>
<host ip="192.0.2.10">https://portal.example.com</host><path><![CDATA[/search]]></path><location><![CDATA[/search [q parameter]]]></location>
<severity>High</severity><confidence>Certain</confidence>
<issueBackground><![CDATA[<p>Input is copied into the page.</p><p>A &lt;script&gt; tag would run.</p>]]></issueBackground>
<remediationBackground><![CDATA[<ul><li>Encode output.</li><li>Check input.</li></ul>]]></remediationBackground>
<issueDetail><![CDATA[The value of <b>q</b> is returned.]]></issueDetail>
<requestresponse><request base64="true"><![CDATA[Q29va2llOiBzZWNyZXQ=]]></request></requestresponse></issue>
<issue><serialNumber>2</serialNumber><type>2097920</type><name>Cross-site scripting (reflected)</name>
<host ip="192.0.2.10">https://portal.example.com</host><path>/find</path><location>/find [name parameter]</location><severity>Medium</severity><confidence>Firm</confidence></issue>
<issue><serialNumber>3</serialNumber><type>99</type><name>Marked wrong</name><host ip="192.0.2.10">https://portal.example.com</host><path>/</path><severity>False positive</severity></issue>
</issues>`;

export const ZAP_XML = `<?xml version="1.0"?>
<OWASPZAPReport programName="ZAP" version="2.16"><site name="https://portal.example.com" host="portal.example.com" port="443" ssl="true"><alerts>
<alertitem><pluginid>10038</pluginid><alertRef>10038-1</alertRef><alert>CSP Header Not Set</alert><name>CSP Header Not Set</name><riskcode>2</riskcode><confidence>3</confidence>
<desc>&lt;p&gt;Content Security Policy isn&amp;apos;t set.&lt;/p&gt;</desc>
<instances><instance><uri>https://portal.example.com/a</uri><method>GET</method><param></param><evidence></evidence></instance><instance><uri>https://portal.example.com/b</uri><method>GET</method></instance></instances>
<solution>&lt;p&gt;Set the header.&lt;/p&gt;</solution></alertitem></alerts></site></OWASPZAPReport>`;

export const ZAP_JSON = JSON.stringify({
  "@programName": "ZAP",
  site: [{ "@name": "https://portal.example.com", "@host": "portal.example.com", alerts: [{ pluginid: "10038", alertRef: "10038-1", name: "CSP Header Not Set", riskcode: "2", desc: "<p>Not set.</p>", solution: "<p>Set the header.</p>", instances: [{ uri: "https://portal.example.com/a", method: "GET", param: "" }] }] }],
});

export const NMAP = `<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap">
<host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="portal.example.com" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24.0"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port><port protocol="tcp" portid="25"><state state="closed"/></port></ports></host>
<host><status state="down"/><address addr="192.0.2.11" addrtype="ipv4"/></host></nmaprun>`;
