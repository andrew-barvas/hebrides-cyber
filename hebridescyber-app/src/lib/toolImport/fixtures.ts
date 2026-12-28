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

const rule = (id: string, more: object = {}) => ({ id, shortDescription: { text: `About ${id}` }, ...more });
const file = (uri: string, startLine?: number) => ({ physicalLocation: { artifactLocation: { uri }, ...(startLine ? { region: { startLine, snippet: { text: "SNIPPET-CODE" } } } : {}) } });

/** One result on a web address, some in files, one that passed, one accepted, and one with no words at all. */
export const SARIF = {
  $schema: "https://json.schemastore.org/sarif-2.1.0.json",
  version: "2.1.0",
  runs: [
    {
      tool: {
        driver: {
          name: "Example Scan",
          rules: [
            rule("js/sql", { fullDescription: { text: "Input reaches a query." }, help: { text: "Use parameters.\n```\nEXPLOIT-SAMPLE\n```\nCheck input." }, properties: { "security-severity": "9.8" } }),
            rule("js/log", { defaultConfiguration: { level: "note" }, messageStrings: { say: { text: "Logs {0} with {{braces}}." } } }),
          ],
        },
      },
      results: [
        { ruleId: "js/sql", ruleIndex: 0, level: "error", message: { text: "A query is built from [q](1)." }, locations: [file("src/db.js", 12)], fixes: [{ artifactChanges: [{ replacements: ["REPLACEMENT-CODE"] }] }] },
        { ruleId: "js/sql", ruleIndex: 0, level: "error", message: { text: "A query is built from id." }, locations: [file("src/user.js", 40)] },
        { ruleId: "js/log", message: { id: "say", arguments: ["a name"] }, locations: [file("src/log.js", 3)] },
        { ruleId: "web-1", level: "warning", message: { text: "No policy is set." }, locations: [file("https://portal.example.com/login?next=PAYLOAD-VALUE")], webRequest: { body: { text: "RAW-REQUEST" } }, webResponse: { body: { text: "RAW-RESPONSE" } } },
        { ruleId: "js/sql", kind: "pass", message: { text: "Fine." }, locations: [file("src/ok.js")] },
        { ruleId: "js/sql", message: { text: "Accepted." }, suppressions: [{ kind: "external", status: "accepted" }], locations: [file("src/ok.js")] },
        { locations: [file("src/what.js")] },
      ],
    },
  ],
};

export const NUCLEI_RESULTS = [
  {
    template: "http/misconfiguration/headers.yaml",
    "template-id": "missing-headers",
    "template-encoded": "RU5DT0RFRA==",
    info: { name: "Missing Headers", author: ["someone"], severity: "low", description: "A header isn't set.", impact: "Pages can be framed.", remediation: "Set the header.", classification: { "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N" } },
    "matcher-name": "x-frame-options",
    type: "http",
    host: "https://portal.example.com",
    "matched-at": "https://portal.example.com/a?q=PAYLOAD-VALUE",
    "extracted-results": ["EXTRACTED-VALUE"],
    request: "GET / HTTP/1.1\r\nCookie: RAW-REQUEST",
    response: "HTTP/1.1 200 OK\r\n\r\nRAW-RESPONSE",
    "curl-command": "curl -X GET CURL-COMMAND",
    interaction: { "raw-request": "RAW-INTERACTION" },
    analyzer_details: "ANALYZER-DETAILS",
    meta: { payload: "META-PAYLOAD" },
    ip: "192.0.2.10",
    timestamp: "2026-12-27T10:00:00Z",
    "matcher-status": true,
  },
  { "template-id": "missing-headers", info: { name: "Missing Headers", severity: "low" }, "matcher-name": "referrer-policy", type: "http", host: "portal.example.com", "matched-at": "https://portal.example.com/b", "matcher-status": true },
  { "template-id": "old-tls", info: { name: "Old TLS", severity: "medium" }, type: "ssl", host: "portal.example.com", port: "443", "matched-at": "portal.example.com:443", "matcher-status": true },
  { "template-id": "other", info: { name: "Elsewhere", severity: "high" }, type: "http", host: "https://portal.example.com", "matched-at": "https://other.example.net/", "matcher-status": true },
  { "template-id": "no-match", info: { name: "Did not match", severity: "high" }, type: "http", host: "https://portal.example.com", "matcher-status": false },
  { "template-id": "odd", info: { name: "No severity", severity: "unknown" }, type: "http", host: "https://portal.example.com", "matcher-status": true },
];
export const NUCLEI_JSONL = `${NUCLEI_RESULTS.map((r) => JSON.stringify(r)).join("\n")}\n`;

const ovResult = (oid: string, name: string, severity: string, more = "") =>
  `<result id="r-${oid}"><name>${name}</name><host>192.0.2.10<asset asset_id="a"/><hostname>portal.example.com</hostname></host><port>443/tcp</port><nvt oid="${oid}"><type>nvt</type><name>${name}</name><cvss_base>${severity}</cvss_base>${more}</nvt><threat>Medium</threat><severity>${severity}</severity><qod><value>80</value><type/></qod><description>Installed version: 1.0 &amp; older</description></result>`;

export const GREENBONE = `<report id="1" format_id="a994b278-1f62-11e1-96ac-406186ea4fc5" extension="xml" content_type="text/xml"><name>2026-12-27</name><report id="1"><scan_run_status>Done</scan_run_status>
<ports start="1" max="-1"><port>443/tcp<host>192.0.2.10</host><severity>9.8</severity></port></ports>
<results start="1" max="100">
${ovResult("1.3.6.1.4.1.25623.1.0.1", "Old Library", "9.8", `<severities score="9.8"><severity type="cvss_base_v3"><score>9.8</score><value>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</value></severity></severities><tags>cvss_base_vector=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H|summary=The library is out of date.|insight=A a|b bug.|impact=It can be taken over.</tags><solution type="VendorFix">Update to 2.0.</solution>`)}
${ovResult("1.3.6.1.4.1.25623.1.0.2", "Older Report", "5.0", "<tags>cvss_base_vector=AV:N/AC:L/Au:N/C:P/I:N/A:N|summary=Old style.|solution=Turn it off.</tags>")}
${ovResult("1.3.6.1.4.1.25623.1.0.3", "Just a log", "0.0", "<tags/>")}
${ovResult("1.3.6.1.4.1.25623.1.0.4", "Wrong one", "-1.0", "<tags/>")}
${ovResult("1.3.6.1.4.1.25623.1.0.5", "", "5.0", "<tags/>")}
<result id="x"><name>Elsewhere</name><host>198.51.100.7</host><port>general/tcp</port><nvt oid="9"><name>Elsewhere</name></nvt><severity>7.5</severity><description/></result>
</results></report></report>`;

export const CSV = `System,Title,Severity,CVSS vector,Description,Fix,Evidence
portal.example.com,"Weak ""admin"" page",High,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N,"First line, with a comma.
Second line.",Limit who can reach it.,Seen on 1 March.
https://portal.example.com/x,Old software,moderate,,,,
,No system given,Low,,,,
other.example.net,Elsewhere,Low,,,,
portal.example.com,Old cookie,Low,AV:N/AC:L/Au:N/C:P/I:N/A:N,,,
`;
