```yaml
rule-providers:
  proxy-priority-domain:
    behavior: domain
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/proxy-priority-domain.yaml"
    interval: 86400

  allow-domain:
    behavior: domain
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/allow-domain.yaml"
    interval: 86400

  allow-ipcidr:
    behavior: ipcidr
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/allow-ipcidr.yaml"
    interval: 86400

  allow-classical:
    behavior: classical
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/allow-classical.yaml"
    interval: 86400

  reject-domain:
    behavior: domain
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/reject-domain.yaml"
    interval: 86400

  reject-ipcidr:
    behavior: ipcidr
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/reject-ipcidr.yaml"
    interval: 86400

  reject-classical:
    behavior: classical
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/reject-classical.yaml"
    interval: 86400

  direct-priority-domain:
    behavior: domain
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/direct-priority-domain.yaml"
    interval: 86400

  direct-priority-ipcidr:
    behavior: ipcidr
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/direct-priority-ipcidr.yaml"
    interval: 86400

  apple-domain:
    behavior: domain
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/apple-domain.yaml"
    interval: 86400

  apple-ipcidr:
    behavior: ipcidr
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/apple-ipcidr.yaml"
    interval: 86400

  apple-classical:
    behavior: classical
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/apple-classical.yaml"
    interval: 86400

  microsoft-domain:
    behavior: domain
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/microsoft-domain.yaml"
    interval: 86400

  microsoft-classical:
    behavior: classical
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/microsoft-classical.yaml"
    interval: 86400

  proxy-domain:
    behavior: domain
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/proxy-domain.yaml"
    interval: 86400

  proxy-ipcidr:
    behavior: ipcidr
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/proxy-ipcidr.yaml"
    interval: 86400

  proxy-classical:
    behavior: classical
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/proxy-classical.yaml"
    interval: 86400

  direct-domain:
    behavior: domain
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/direct-domain.yaml"
    interval: 86400

  direct-ipcidr:
    behavior: ipcidr
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/direct-ipcidr.yaml"
    interval: 86400

  direct-classical:
    behavior: classical
    format: yaml
    url: "https://raw.githubusercontent.com/GavinBS/rules/main/rules/direct-classical.yaml"
    interval: 86400

rules:
  - "RULE-SET,proxy-priority-domain,PROXY" # Domain rules.
  - "RULE-SET,allow-domain,DIRECT" # Domain rules.
  - "RULE-SET,allow-classical,DIRECT" # Other rules.
  - "RULE-SET,allow-ipcidr,DIRECT,no-resolve" # IP ranges.
  - "RULE-SET,reject-domain,REJECT" # Domain rules.
  - "RULE-SET,reject-classical,REJECT" # Other rules.
  - "RULE-SET,reject-ipcidr,REJECT,no-resolve" # IP ranges.
  - "RULE-SET,direct-priority-domain,DIRECT" # Domain rules.
  - "RULE-SET,direct-priority-ipcidr,DIRECT,no-resolve" # IP ranges.
  - "DOMAIN-SUFFIX,time.apple.com,DIRECT" # Apple time service.
  - "DOMAIN-SUFFIX,time.asia.apple.com,DIRECT" # Apple time service (Asia).
  - "RULE-SET,apple-domain,Apple" # Domain rules.
  - "RULE-SET,microsoft-domain,Microsoft" # Domain rules.
  - "RULE-SET,apple-classical,Apple" # Other rules.
  - "RULE-SET,microsoft-classical,Microsoft" # Other rules.
  - "RULE-SET,proxy-domain,PROXY" # Domain rules.
  - "RULE-SET,direct-domain,DIRECT" # Domain rules.
  - "RULE-SET,proxy-classical,PROXY" # Other rules.
  - "RULE-SET,direct-classical,DIRECT" # Other rules.
  - "RULE-SET,apple-ipcidr,Apple,no-resolve" # IP ranges.
  - "RULE-SET,proxy-ipcidr,PROXY,no-resolve" # IP ranges.
  - "RULE-SET,direct-ipcidr,DIRECT,no-resolve" # IP ranges.
  - "GEOIP,CN,DIRECT" # Regional fallback.
  - "MATCH,PROXY" # Default policy.
```
