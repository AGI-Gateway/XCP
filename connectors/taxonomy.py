"""
connectors.taxonomy: a navigable classification for the catalog.

Nearly ten thousand servers is an inventory, not something a person or an agent
can navigate. This gives every entry exactly one primary category, so the catalog
can be browsed, filtered and routed by domain.

HOW AN ENTRY IS PLACED
----------------------
Every category has two lists. `names` are products and vendors, and `terms` are
the words of the field. Each one that occurs adds to the category's score, and
the highest score wins. A match in the entry's own name counts for more than one
in its description, and the start of a description for more than its end, where
authors tend to list everything their server also works with. On a tie, the
category that comes first in the list wins.

Only WHOLE words count. An earlier version looked for fragments, so "provide"
and "guide" matched "ide", "digital" matched "git", and one entry in five that
`dev-tools` held had nothing to do with development.

WHAT A CATEGORY DOES NOT SAY
----------------------------
It is a navigation aid, never a sign of trust. It says what a server claims to
do. Only its verification status and trust class say whether to believe it.
"""

from __future__ import annotations

import re
from typing import Iterable

# (id, what it covers, product and vendor names, words of the field)
# A trailing * matches any ending: "vulnerab*". Order matters for ties only.
CATEGORY_RULES: list[tuple[str, str, str, str]] = [
    ("finance-payments", "Payments, banking, markets, accounting and crypto",
     """stripe|paypal|square|adyen|plaid|quickbooks|xero|freshbooks|coinbase|binance|kraken|
     solana|ethereum|bitcoin|polygon|uniswap|polymarket|kalshi|coingecko|coinmarketcap|defillama|
     hyperliquid|metatrader|mt5|tradingview|interactive brokers|alpaca|etoro|zerodha|robinhood|
     yahoo finance|yfinance|baostock|tushare|akshare|kukapay|modern treasury|wise|revolut|mercury|
     razorpay|mercado pago|mercadopago|paddle|lemon squeezy|chargebee|recurly|creem|payermax|
     mastercard|visa|x402|usdc|ledger|metamask|firefly iii|ynab|monarch money|frankfurter|
     increase.com|wealthreader|debitura|lightning network|evm|erc20|nft|opensea|dune|etherscan|
     chainlink|aave|jupiter|pump.fun|okx|bybit|ccxt|iaptic|revenuecat|iucto|lexware|pinelabs|cashfree|
     nordigen|gocardless|openbanking|hedera|algorand|cardano|tron|ton|sui|aptos|starknet|web3|walletobjects|
     bank of england|fred|edgar|sec edgar|financial modeling prep|alpha vantage|finnhub|twelve data|1forge|alipay|moneybird|qonto|bunq|dwolla|bitbank|bit2me|upbit|bnb chain|bsc|moralis|oraichain|stellar|soroban|metronome|fewsats|almanak|diamond hands|alchemy|actual budget|cryptopanic|rootstock|arbitrum|monaco sdk|triton one|cedulon|openfigi|ibanapi""",
     """payment|pay|payout|invoice|invoicing|billing|crypto|cryptocurrency|cryptocurrencies|blockchain|on-chain|
     onchain|trading|trader|trade|wallet|bank|banking|finance|financial|accounting|bookkeeping|
     tax|taxes|vat|defi|dex|swap|stock|stock market|equities|equity|etf|options chain|forex|
     currency|exchange rate|currency exchange|portfolio|investment|investing|investor|loan|credit card|credit score|
     credit bureau|merchant|escrow|micropayment|token price|liquidity|yield farming|staking|stablecoin|dao|smart contract|
     prediction market|market data|earnings|dividend|ledger|expense|budgeting|debt|insurance|treasury|
     transaction|cross-chain|bridge asset|memecoin|payroll tax|psd2|subscription billing|chargeback|acquirer|fear greed|fear and greed|iban|bic|swift code"""),

    ("security", "Security testing, compliance, secrets and identity",
     """1password|bitwarden|hashicorp vault|okta|auth0|keycloak|snyk|semgrep|burp|burp suite|metasploit|nmap|
     nuclei|virustotal|shodan|censys|crowdstrike|wazuh|splunk soar|splunk enterprise security|ghidra|ida pro|radare2|
     wireshark|vanta|drata|visotrust|viso trust|transcend|osv|cve|nvd|mitre|att&ck|owasp|soc2|soc 2|gdpr|hipaa|
     doppler|envault|infisical|clerk|workos|descope|trivy|falco|opa|hackerone|zap|kali|kysigned|sentinelone|
     maltego|yara|sigma|elastic security|abuseipdb|greynoise|urlscan|hibp|have i been pwned|zscaler|tenable|qualys|attackforge|bloodhound|thales|ciphertrust|aikido|onyx|chkp|check point|openape|trycompai|comp ai|ipqualityscore|safebrowsing|webrisk|accessapproval|policyanalyzer|policytroubleshooter|smile checks""",
     """security|secure|vulnerab*|pentest*|penetration test*|exploit|compliance|audit trail|threat|malware|
     forensic|secret|secret manage*|credential|encryption|encrypt|encrypted|decrypt|firewall|siem|phishing|fraud|
     identity|authentication|authorization|oauth|sso|iam|access control|attestation|certificate|
     pii|redact*|privacy|password|2fa|totp|cryptograph*|cyber*|osint|zero-trust|prompt injection|guardrail|
     risk|consent|captcha|reverse engineer*|disassembl*|decompil*|red team|supply chain attack|sbom|
     sanctions|kyc|aml|tamper*|ed25519|allowlist|passkey|policy governance|data protection|abuse"""),

    ("health", "Medicine, clinical data, fitness and wearables",
     """oura|whoop|strava|fitbit|garmin|apple health|healthkit|withings|hevy|myfitnesspal|fhir|epic ehr|openfda|
     fda|clinicaltrials|clinicaltrials.gov|dicom|icd-10|rxnorm|snomed|medplum|cronometer|peloton|intervals.icu|
     trainingpeaks|dexcom|nightscout|betterdoctor|infermedica|drugbank|nppes|npi|zydsoft|opennutrition""",
     """health|healthcare|medical|medicine|clinical|patient|hospital|doctor|physician|drug|pharma*|
     disease|diagnosis|symptom|fitness|workout|sleep|nutrition|calorie|diet|wellness|mental health|
     therapy|therapist|biomarker|ehr|running coach|training plan|glucose|dental|pharmacy|medication|caregiver|ayurved*|cancer|disease*|genetic test*"""),

    ("government-law", "Legislation, courts, public records and official statistics",
     """data.gov|census|usaspending|sam.gov|congress|eur-lex|legifrance|courtlistener|uspto|epo|gov.uk|bclaws|
     data.gouv|datagouv|e-gov|e-stat|eurostat|world bank|worldbank|oecd|imf|bls|regulations.gov|federal register|
     companies house|dart|opendart|insee|ibge|statcan|destatis|ofac|open data portal|ckan|gleif|brreg|cnpj|
     national archives|citizens advice|parliament|bundestag|fec|nyc open data|socrata|interzoid|krs|openregister|e-arveldaja|apisetu.gov.in|gov|epa.gov""",
     """government|public sector|federal|legislation|legislative|law|laws|legal|lawyer|attorney|court|case law|statute|
     regulation|regulatory|patent|trademark|tender|public procurement|municipal|civic|citizen|election|
     voting|vote|parliament*|open data|public record|census|official statistic*|litigation|
     permit|zoning|immigration|passport|police|crime|business registry|company registry|ministry|legislature|
     politician|politics|political|gazette"""),

    ("education", "Courses, classrooms and study tools",
     """exlibrisgroup.com|anki|canvas lms|moodle|google classroom|classroom|blackboard|learndash|duolingo|khan academy|coursera|
     udemy|clever.com|learnifier|schoology|brightspace|leetcode|quizlet|edx|piazza|gradescope|lumi|kahoot|blue alliance|statbotics|first robotics""",
     """education|educational|student|teacher|school|university|campus|course|lms|e-learning|elearning|curriculum|
     flashcard|quiz|exam|homework|tutor|tutoring|lesson|classroom|learning management|spaced repetition|syllabus|academy|
     study|learner|teaching|degree"""),

    ("travel-transport", "Flights, hotels, trips, transit and shipping",
     """deutschebahn|fahrplan|amadeus|skyscanner|booking.com|airbnb|expedia|tripadvisor|tripit|kayak|duffel|amtrak|uber|lyft|
     sncf|deutsche bahn|12306|flightradar*|flightaware|opensky|gtfs|tfl|transport for london|citybikes|fedex|ups|dhl|usps|shippo|easypost|
     shipstation|aftership|ship24|signalk|marinetraffic|turo|flixbus|trafi|navitia|sabre|travelpayouts|hotelbeds|lufthansa|ryanair|variflight|hetras|openalpr""",
     """travel|flight|airline|airport|hotel|trip|itinerary|train|railway|rail|bus|transit|public transport|
     timetable|departure|car rental|parking|vehicle|automotive|car|driver|vehicle fleet|fleet management|shipping|shipment|parcel|package tracking|
     courier|freight|logistics|vessel|maritime|aviation|aircraft|cruise|taxi|ride|ev charging|bike|vin|visa requirement|
     tourism|tourist|accommodation|vacation|camping|license plate*|number plate*"""),

    ("location-weather", "Maps, geospatial data and weather",
     """google maps|openstreetmap|osm|mapbox|amap|baidu maps|gaode|here maps|arcgis|esri|qgis|postgis|openweather*|
     open-meteo|accuweather|noaa|weatherbit|tomorrow.io|geoapify|ipinfo|what3words|tomtom|copernicus|
     earth engine|sentinel-2|mapserver|cesium|ordnance survey|groundhog-day|national weather service|windy|ip2location|onemap""",
     """weather|forecast|map|maps|mapping|geospatial|geocod*|geolocation|location|gis|satellite|coordinate|elevation|
     terrain|place|places|address validation|address|postal code|postcode|zip code|climate|earthquake|tide|air quality|rainfall|
     timezone|spatial|nearby|routing|directions|geography|geo|sunrise|storm|hurricane|flood|wildfire|ocean"""),

    ("cloud-infra", "Cloud platforms, containers, IaC and deployment",
     """azure.com|amazonaws.com|kubernetes|k8s|docker|podman|terraform|opentofu|pulumi|ansible|aws|azure|gcp|google cloud|
     cloudflare|vercel|netlify|heroku|fly.io|railway|render.com|digitalocean|hetzner|linode|akamai|ovh|vultr|scaleway|
     alibaba cloud|aliyun|tencent cloud|huawei cloud|oracle cloud|oci|openshift|rancher|argo cd|argocd|helm|istio|nomad|
     vmware|esxi|vcenter|proxmox|nutanix|openstack|nixos|cloud run|lambda|ec2|s3|minio|tigris|cert-manager|
     infomaniak|cpanel|plesk|coolify|dokploy|dokku|portainer|unraid|truenas|synology|koyeb|clever cloud|1panel|hostinger|containerd|northflank|
     apisix|kong|nginx|traefik|caddy|harness|spinnaker|servicebroker|cloudformation|cdk|ibm cloud|crossplane|flux cd|slurm|runpod|googleapis.com|consul|higress|kubesphere|netapp|ipfs|storacha|opendal|hatchbox|red hat insights|doit|mia-platform|gkehub|remotebuildexecution|workloadmanager|migrationcenter|datafusion|artifactregistry|tpu""",
     """cloud|serverless|infrastructure|iac|infrastructure as code|devops|deploy|deployment|provision*|
     vps|cluster|container|virtual machine|vm|hypervisor|hosting|api gateway|load balanc*|autoscal*|bucket|
     object storage|cdn|edge function|registry image|orchestrator|paas|cloud cost|finops|compute|gpu cluster|homelab|storage service*"""),

    ("networking", "DNS, domains, VPNs, routers and network equipment",
     """tailscale|wireguard|netbird|zerotier|unifi|ubiquiti|mikrotik|cisco|juniper|opnsense|pfsense|fortinet|fortigate|
     palo alto|panorama|openwrt|meraki|arista|aruba|netbox|godaddy|namecheap|porkbun|cloudns|gandi|spaceship|
     domainsdb|whois|rdap|pihole|pi-hole|adguard|infoblox|netmiko|routeros|ngrok|nautobot|bgp|ripe|zeek|simplivpn|trafficdirector|librenms""",
     """dns|domain|domain name|domain registra*|vpn|router|network|network device|network automation|networking|subnet|ip address|
     port forwarding|reverse proxy|packet capture|pcap|snmp|switch|wifi|wi-fi|tunnel|ping|traceroute|tls|port scan*|
     nameserver|tailnet|bandwidth|latency"""),

    ("observability", "Monitoring, logging, tracing and incident response",
     """grafana|prometheus|sentry|datadog|new relic|newrelic|pagerduty|opsgenie|dynatrace|honeycomb|axiom|splunk|kibana|
     loki|jaeger|opentelemetry|otel|zabbix|nagios|uptime kuma|statuspage|airbrake|rollbar|bugsnag|logfire|langfuse|
     langsmith|helicone|signoz|better stack|betterstack|coralogix|victoriametrics|influxdb|checkmk|netdata|raygun|appdynamics|
     incident.io|rootly|firehydrant|cloudwatch|app insights|application insights|instana|phoenix arize|arize|graylog|gremlin|ilert|last9|langwatch|tianji|appsignal|healthchecks.io|healthchecks|metoro|nightingale|oneuptime""",
     """monitor|monitoring|observab*|logging|log|logs|telemetry|metric|metrics|tracing|trace|alert|alerting|incident|uptime|
     on-call|error tracking|crash|health check|status page|slo|root cause|postmortem|token usage|cost tracking|jvm|chaos engineering|freshness|data freshness"""),

    ("analytics-bi", "Product analytics, dashboards and business intelligence",
     """google analytics|ga4|mixpanel|amplitude|posthog|plausible|umami|matomo|heap|segment|looker|tableau|power bi|
     powerbi|metabase|superset|redash|lightdash|thoughtspot|qlik|sisense|domo|hex|mode analytics|plainsignal|tm1|
     planning analytics|microsoft clarity|clarity|hotjar|fullstory|appsflyer|adjust|branch.io|sensor tower|appfigures|statsig|
     launchdarkly|optimizely|growthbook|flagsmith|echarts|chartmogul|baremetrics|similarweb|deepnote|evidence.dev|cube.js|gooddata|omni|triplewhale|triple whale|storesignal|sas viya|jmeter""",
     """analytics|dashboard|business intelligence|bi|kpi|chart|charts|visualization|data visualization|report|reporting|
     a/b test*|experiment|feature flag|funnel|cohort|retention|web traffic|statistical analysis|regression analysis|
     data analysis|semantic layer|spreadsheet analysis|survey|forecasting|aso|app store optimization"""),

    ("data-stores", "Databases, warehouses, vector stores and data pipelines",
     """postgres|postgresql|mysql|mariadb|sqlite|mongodb|redis|valkey|clickhouse|snowflake|bigquery|databricks|duckdb|motherduck|
     elasticsearch|opensearch|solr|neo4j|supabase|firebase|firestore|dynamodb|cassandra|scylla|pinecone|qdrant|weaviate|chroma|
     chromadb|milvus|lancedb|oracle database|oracle db|sql server|mssql|db2|cockroach*|planetscale|neon|turso|tidb|greptimedb|
     timescale*|questdb|pinot|druid|trino|presto|starrocks|doris|hive|iceberg|delta lake|dremio|dbt|airbyte|fivetran|
     airflow|dagster|prefect|openmetadata|datahub|couchbase|couchdb|arangodb|surrealdb|dgraph|memgraph|teradata|vertica|
     redshift|spanner|alloydb|prisma|hasura|nocodb|baserow|airtable|pocketbase|convex|exasol|sap hana|kdb|fauna|xata|parquet|
     bigtable|bigqueryconnection|bigquerydatatransfer|sqladmin|datastore|dbhub|teable|nl2sql|text2sql|cognite|typesense|meilisearch|iotdb|astra db|datastax|dolt|gravitino|great expectations|keboola|ms fabric|microsoft fabric|dataverse|instantdb|instant apps|turbopuffer|peaka|verodat|dataform|datastream|metastore|bigqueryreservation|treasure data|rushdb|aiven|area120tables|centia|upstash""",
     """database|databases|sql|nosql|warehouse|data warehouse|data lake|lakehouse|vector database|vector store|vector db|vector|etl|elt|
     data pipeline|data catalog|data lineage|data quality|schema migration|query builder|graph database|time series|
     time-series|key-value|orm|csv|dataframe|tabular|text-to-sql|read-only sql|data modeling|stored procedure"""),

    ("mcp-tooling", "Gateways, proxies, frameworks, registries and tests for MCP itself",
     """fastmcp|fastapi mcp|mcp-proxy|mcpo|mcp inspector|mcp-inspector|mcphub|mcp hub|metamcp|smithery|glama|pulsemcp|
     mcp compass|pluggedin|plugged.in|mcp router|mcp gateway|mcp-framework|mcp registry|mcp-remote|toolhive|mcp-cli|
     mcp-bridge|openapi-mcp|openapi mcp|spec.modelcontextprotocol|awesome-mcp|mcp.run|supergateway|mcp sdk|modelcontextprotocol sdk|
     mcp-agent|mcp-manager|mcp manager|mcp dock|mcp builder|mcp-builder|nitrostack|mcp-ui|mcp apps|everything server|postman|mcp badges|foxy contexts|mcpc|mcptools|universal mcp|mcp-go|swaggerhub|typespec|apigeeregistry|createmcp|goke|membrane|tiny stdio mcp server|tiny http mcp server""",
     """mcp proxy|mcp server manage*|mcp servers in one|multiple mcp|mcp client|mcp clients|mcp framework|building mcp|build mcp|create mcp|
     mcp server template|mcp template|mcp server boilerplate|boilerplate|mcp server example|example mcp|sample mcp|demo mcp|
     mcp discovery|mcp tool discovery|tool discovery|mcp servers|hello world|starter|template mcp|mcp implementation|mcp server implementation|
     mcp tools|mcp aggregat*|aggregat* mcp|mcp marketplace|mcp server registry|mcp integration|
     openapi to mcp|rest api to mcp|openapi|swagger|expose any|any api|any rest|any openapi|turn any|graphql to mcp|as mcp tools|into mcp|
     stdio bridge|stdio proxy|tool schema|tools/list|testing mcp|mcp testing|test mcp|mcp test|scaffold*|mcp server generator|
     mcp server for testing|e2e testing purposes|conformance|mcp protocol|features of the mcp|mcp tool|mcp config*|implementation of mcp|cli tool into|remote mcp|mcp server creation|context servers|mcp server framework|dynamic mcp|mcp server definition*|mcp server config*|mcp traffic|mcp server traffic"""),

    ("dev-tools", "Coding, version control, CI, testing and developer documentation",
     """github|gitlab|bitbucket|gitea|forgejo|gerrit|azure devops|jira|linear|jenkins|circleci|buildkite|teamcity|travis|
     github actions|vscode|vs code|jetbrains|intellij|neovim|nvim|vim|emacs|xcode|android studio|xcodebuild|sonarqube|sonarcloud|sonar|
     npm|pypi|nuget|maven|gradle|crates.io|homebrew|goreleaser|context7|devdocs|storybook|chromatic|shadcn|shadcn/ui|chakra|chakra ui|ark ui|mui|material ui|
     tailwind|tailwindcss|svelte|react|react native|vue|nuxt|next.js|nextjs|vite|angular|astro|laravel|rails|django|spring|spring boot|flutter|expo|
     dotnet|.net|rust|golang|clojure|kotlin|swift|typescript|javascript|jupyter|ipython|replit|codesandbox|stackblitz|e2b|
     testrail|browserstack|lambdatest|sauce labs|cypress|vitest|jest|pytest|appium|detox|maestro|xray|qase|testmo|
     sourcegraph|tree-sitter|ast-grep|ripgrep|serena|repomix|gitingest|chrome devtools|firefox devtools|lighthouse|bruno|insomnia|
     hoppscotch|swiftui|cocoapods|uikit|primeng|radix|daisyui|ant design|antd|naive ui|element plus|vuetify|gluestack|stackoverflow|stack overflow|
     redmine|youtrack|shortcut|plane.so|backlog|openrpc|graphql|grpc|protobuf|websocket|salesforce dx|apex|abap|phpstorm|php|composer|
     wrangler|codacy|coderabbit|deepwiki|gitkraken|gitmcp|git|cobol|solidity|foundry|hardhat|verilog|sentry cli|crowdin|lokalise|simplelocalize|phrase|gitee|phabricator|jujutsu|jj|eslint|knip|rsdoctor|rspack|yapi|adonisjs|nestjs|xstate|sapui5|openui5|ui5|flyonui|magic ui|tdesign|primeui|vibe design system|pyreon|archlint|bitrise|faker|reqlan|opslevel|theia|remix|contextlint|cortex docs|mantis|cap applications|pgyer|zeroheight|eventcatalog|nrepl|atest|caffeine ai|caffeineai|caffeine mcp|microsandbox|deepview|keygen|locofy|chrome web store|testchimp|jellyfish|proctor|superblocks|cursor rules|grep|unleash|burger ui|bt820|ulink|powertools|reportportal|bugbug|marimo|codemirror|erispulse|microsoft learn|microsoftdocs|perfetto""",
     """code|coding|codebase|repository|repositories|repo|repos|pull request|merge request|commit|diff|source code|ide|compil*|lint|linter|
     linting|formatter|debug|debugger|debugging|refactor*|unit test|test automation|testing|test case|test suite|qa|ci/cd|ci|
     package manager|dependency|dependencies|package|changelog|release notes|sdk|library docs|library documentation|documentation|developer|developers|
     software development|software engineer*|api docs|api documentation|component library|ui component|components|frontend|
     front-end|backend|ast|language server|lsp|programming|script|scripting|regex|code review|static analysis|technical debt|
     tech stack|issue track*|bug|bugs|developer tool*|devtools|monorepo|hooks|css|interpreter|repl|sandbox|execute code|code execution|
     architecture decision|adr|spec-driven|software architecture|localization file|i18n|design system|e2e|mock server|webhook test*|accessibility|wcag|a11y|environment variable*|fake data|mock data|function signature*|requirement*|deep link*|chrome extension*|browser extension*|build artifact*|app distribution|sdk docs|state machine*"""),

    ("websites-cms", "Content management, site builders and SEO",
     """wordpress|drupal|joomla|ghost|webflow|wix|squarespace|contentful|sanity|strapi|storyblok|prismic|directus|payload|
     payload cms|aem|adobe experience manager|sitecore|umbraco|hugo|framer|elementor|saltcorn|dato|datocms|kontent|
     hygraph|butter cms|pantheon|search console|google search console|ahrefs|semrush|moz|serpstat|dataforseo|screaming frog|indexnow|
     pagespeed|gutenberg|wpengine|typo3|optimizely cms|headless cms|contao|kirby|tina|medium.com|substack|devto|dev.to|hashnode|webiny|uniform|burger editor|burgereditor|elmapicms|acceleratedmobile|pwa|linkinator|builtwith|wpgoldmine""",
     """cms|content management|website builder|site builder|landing page|landing pages|website|websites|blog|blogging|blog post|seo|backlink|sitemap|
     web hosting|static site|web page builder|keyword research|serp|organic|generative engine optimization|geo audit|ai visibility|
     llms.txt|structured data|schema markup|publishing|link check*|broken link*|accelerated mobile|web accessibility"""),

    ("browsing-scraping", "Browsers, crawlers, scrapers and web fetch",
     """playwright|puppeteer|selenium|firecrawl|browserbase|browserless|browser use|browser-use|crawl4ai|apify|bright data|brightdata|
     scrapy|scrapegraph*|jina|jina reader|hyperbrowser|steel.dev|oxylabs|zenrows|scrapingbee|import.io|readability|wayback|
     wayback machine|internet archive|chromium|camoufox|cdp|oxylabs|decodo|scrapfly|diffbot|agentql|stagehand|markdownify|html2text|patchright|webpilot|anycrawl|microlink|versionhistory|screenshotone|expandai|browshot""",
     """browser|browser automation|browser control|headless|headless browser|scrape|scraper|scraping|crawl|crawler|crawling|web page|webpage|web pages|
     fetch|fetch url|fetching|html to markdown|html|web content|web extraction|proxy network|anti-bot|url to markdown|web data|web automation|
     web screenshot|dom|web archive|website screenshot*|screenshots of any website"""),

    ("social-media", "Social networks, publishing and creators",
     """twitter|x.com|x/twitter|tweet|tweets|bluesky|at protocol|atproto|mastodon|activitypub|fediverse|threads|instagram|facebook|tiktok|douyin|
     linkedin|reddit|pinterest|snapchat|rednote|xiaohongshu|xhs|bilibili|weibo|zhihu|nostr|farcaster|lemmy|hacker news|hackernews|
     youtube|vimeo|tokportal|buffer|hootsuite|ayrshare|outx|anysite|typefully|patreon|onlyfans|quora|product hunt|producthunt|
     wechat official account|vk|vkontakte|lens protocol|discourse|luminarylane|publer|metricool|kick|yutu|qiita|pplog|googleapis.com-plus""",
     """social|social media|social network|social post*|influencer|creator|followers|hashtag|viral|post scheduling|schedule posts|timeline|
     social listening|content creator|forum|comment moderation|engagement|transcript|subtitles|subreddit|video transcript"""),

    ("communication", "Chat, email, telephony and meetings",
     """slack|discord|telegram|whatsapp|microsoft teams|ms teams|teams|gmail|outlook|imap|smtp|protonmail|fastmail|zoom|google meet|
     twilio|telnyx|sinch|vonage|nexmo|nexmo.com|plivo|messagebird|bird|eztexting|clicksend|ringcentral|dialpad|aircall|matrix|mattermost|rocket.chat|
     zulip|signal messenger|imessage|line messaging|line official|line bot|line|wechat|wecom|feishu|lark|dingtalk|kakao*|viber|sendgrid|mailgun|postmark|resend|mailjet|
     mailtrap|agentmail|mailpit|maildev|fireflies|otter.ai|granola|fathom|tldv|recall.ai|read.ai|webex|jitsi|calendly|cal.com|google calendar|
     caldav|carddav|google chat|intercom chat|pushover|ntfy|pushbullet|onesignal|courier.com|novu|knock|gotify|apple mail|fax|exchange server|ews|nylas|retell|vapi|bland ai|pubnub|meetlys|unthread|twist|contactcenter*|fcm|getgo.com|retellai|retell ai""",
     """chat|email|e-mail|mail|mailbox|calendar|meeting|meetings|sms|mms|messaging|messages|inbox|phone call|phone calls|phone number|phone|telephony|voip|sip|voice call|
     call transcript*|call recording|notification|notifications|push notification|conversation|newsletter delivery|appointment|contacts|
     attachment|video call|conferencing|conference call|webinar|voicemail|scheduling|availability|messenger|instant messaging|channels"""),

    ("crm-sales", "CRM, marketing, advertising and customer support",
     """salesforce|hubspot|hubapi.com|pipedrive|zoho|zoho crm|attio|close.com|copper|dynamics 365|zendesk|intercom|freshdesk|help scout|gorgias|
     front.com|mailchimp|klaviyo|brevo|activecampaign|convertkit|marketo|pardot|customer.io|braze|iterable|sendy|mailerlite|
     outreach.io|salesloft|apollo.io|apollo|lemlist|instantly|smartlead|zoominfo|clearbit|hunter.io|explorium|clay|lusha|google ads|facebook ads|meta ads|
     adwords|tiktok ads|linkedin ads|bing ads|amazon ads|adroll|gomarble|admob|adsense|taboola|influship|dealsurface|chatwoot|crisp|tidio|drift|
     gohighlevel|highlevel|servicetitan|gong|chorus|trustpilot|yotpo|typeform|surveymonkey|jotform|tally|wenjuanxing|mailrith|dv360|
     displayvideo|dfareporting|adexchange*|campaign manager|listmonk|mautic|suitecrm|twenty|kommo|bitrix24|amocrm|loops.so|egain|wukongcrm|72crm|dovetail|localservices|canny""",
     """crm|lead|leads|lead generation|sales|sales pipeline|marketing|campaign|campaigns|customer support|customer service|helpdesk|help desk|ticketing|support ticket|
     advertising|advertiser|ads|ad campaign*|newsletter|email marketing|prospect|prospects|prospecting|outreach|b2b|gtm|go-to-market|customer data|customer|customers|
     customer feedback|feedback|nps|deals|loyalty|promotion|enrichment|contact enrichment|affiliate|branding|brand|copywriting|pitch|form builder|forms"""),

    ("ecommerce", "Storefronts, orders, inventory and marketplaces",
     """shopify|woocommerce|magento|bigcommerce|prestashop|vtex|vtex.local|commercetools|saleor|medusa|amazon seller|amazon sp-api|sp-api|etsy|ebay|
     walmart|aliexpress|alibaba|1688|taobao|jd.com|rakuten|mercado libre|mercadolibre|shopee|lazada|gumroad|printful|printify|doordash|
     instacart|cs-cart|shopware|ecwid|snipcart|spree|allegro|bol.com|otto|zalando|keepa|jungle scout|walletobjects merchant|temu|flipkart|target.com|
     content api for shopping|ebay.com|vendure|dealx|manufacturers|medusajs|ikas|cartwright""",
     """ecommerce|e-commerce|storefront|online store|online shop|shop|shopping|product catalog|product listing|products|product search|product data|inventory|order manage*|orders|
     cart|checkout|marketplace|retail|retailer|seller|sku|catalog management|price comparison|price track*|deals and coupons|coupon|coupons|merchandis*|
     dropshipping|fulfillment|wholesale|gift card|second-hand|classifieds"""),

    ("business-operations", "ERP, HR, procurement, contracts and back-office systems",
     """odoo|sap|netsuite|erpnext|frappe|dynamics|dynamics nav|business central|workday|bamboohr|gusto|rippling|deel|finch|personio|hibob|
     greenhouse|lever|ashby|workable|servicenow|syncronow|jira service management|topdesk|freshservice|glpi|docusign|hellosign|dropbox sign|pandadoc|signnow|
     ironclad|coupa|ariba|bexio|holded|dolibarr|totvs|sage|acumatica|planfix|dversum|moysklad|1c|harvest|toggl|clockify|tempo|
     adp|paychex|factorial|sesame hr|indeed|upwork|kintone|ibm maximo|camunda|appian|pega|open-xchange|procore|buildium|appfolio|guesty|hostaway|lodgify|toast|lightspeed|clover|lapras|kickflow|rent2b|digisign|garoon|humaans|procurement|metronome billing|moodle workplace|elixium""",
     """erp|hr|human resources|payroll|recruiting|recruitment|recruiter|hiring|job search|job board|job posting|jobs|resume|cv|candidate|employee|workforce|onboarding|
     procurement|supplier|vendor management|contract|contracts|contract management|e-signature|esignature|e-sign|electronic signature|
     back office|back-office|business management|itsm|service management|time tracking|timesheet|bpm|business process|enterprise resource|property management|
     real estate|realtor|rental property|rental listing*|mortgage|asset management|warehouse management|supply chain|manufacturing execution|consulting|startup|company data|b2b data|firmographic|
     business|organization chart|okr|okrs|field service|digital signature*|background check*|license management"""),

    ("productivity", "Notes, documents, tasks, projects and office files",
     """notion|confluence|asana|trello|monday.com|monday|clickup|todoist|google docs|google drive|google sheets|google slides|google tasks|googletasks|google workspace|
     google keep|onedrive|sharepoint|dropbox|box|kdrive|nextcloud|owncloud|microsoft 365|office 365|m365|microsoft graph|excel|xlsx|word document|docx|powerpoint|
     pptx|libreoffice|onlyoffice|wps|coda|obsidian|logseq|roam|joplin|evernote|onenote|apple notes|bear|craft|things3|things 3|things|omnifocus|ticktick|taskwarrior|
     apple reminders|reminders|habitify|basecamp|wrike|smartsheet|teamwork|taskeract|tana|anytype|siyuan|affine|appflowy|outline|bookstack|dokuwiki|mediawiki|wiki.js|xwiki|
     zotero|readwise|raindrop|instapaper|pocket|linkding|karakeep|miro|mural|excalidraw|xmind|justrelease|quip|slite|slab|gitbook|yuque|flomo|
     vikunja|kanboard|wekan|openproject|leantime|taskade|height|beeminder|rustpad|hackmd|paperless|paperless-ngx|papra|mem.ai|heptabase|capacities|hwp|hwpx|memos|ynab todo|targetprocess|tartget process|aha|plane so|plane mcp|kelvin6365 plane|makeplane|freedcamp|workflowy|growi|cosense|scrapbox|thebrain|harmonica|gezhe|google admin|admin directory|groupssettings|drivelabels|licensing|upnote|pingcode|microsoft.com graph|graph.microsoft.com|yandex tracker""",
     """note|notes|note-taking|task|tasks|task manage*|to-do|todo|to-do list|project manage*|kanban|wiki|document|documents|document management|spreadsheet|spreadsheets|presentation|presentations|slides|
     office|reminder|bookmark|bookmarks|mind map|mindmap|whiteboard|workspace|knowledge workspace|file sharing|cloud storage|productivity|journal|journaling|diary|planner|planning|
     habit|pomodoro|agenda|meeting notes|markdown|sprint|backlog|collaborat*|personal assistant|checklist|word processing|template document|pdf form|ppt|deliberation|popup organizer"""),

    ("media-design", "Images, audio, video, 3D, PDF and design tools",
     """figma|canva|sketch|penpot|adobe|photoshop|illustrator|premiere|after effects|davinci resolve|indesign|blender|maya|cinema 4d|houdini|sketchup|fusion 360|
     freecad|openscad|solidworks|autocad|onshape|rhino|kicad|easyeda|comfyui|stable diffusion|midjourney|dall-e|flux|ideogram|replicate|fal.ai|fal|runway|kling|luma|veo|sora|
     nano banana|elevenlabs|whisper|suno|udio|ffmpeg|imagemagick|cloudinary|imgix|imagekit|transloadit|mux|gimp|inkscape|krita|affinity|lottie|lottiefiles|rive|
     unsplash|pexels|pixabay|giphy|shutterstock|getty|flickr|obs|obs studio|ableton|reaper|logic pro|fl studio|supercollider|midi|sonic pi|mermaid|plantuml|graphviz|draw.io|drawio|
     heygen|synthesia|d-id|descript|opus clip|remotion|manim|minimax|hailuo|seedance|seedream|qwen-image|iconify|icon composer|font awesome|google fonts|coolors|bim|ifc|revit|dgidb|gamma|slideshot|vizcom|spline|meshy|tripo|zoo|napkin|napkin ai|motiff|gyazo|dino-x|doubao vision|shadertoy|flora|sunra|pinepaper|freebeat|recorder|touchdesigner|googleapis.com-poly|blueprint3d|twelvelabs|twelve labs""",
     """image|images|image generat*|image edit*|video|videos|video generat*|video edit*|audio|speech|text-to-speech|speech-to-text|tts|stt|voice clon*|transcribe|transcription|voice|
     design|designer|graphic design|render|rendering|3d|3d model*|cad|photo|photos|photograph*|diagram|diagrams|diagramming|flowchart|screenshot|icon|icons|svg|logo|animation|motion graphics|illustration|art|artwork|
     color palette|colors|typography|font|pdf|ocr|podcast|text-to-image|text-to-video|image-to-video|picture|media asset|digital asset|dam|creative|thumbnail|avatar|
     sound|music generation|wallpaper|meme|memes|watermark|infographic|carousel|shader|glsl|object detection|vision model*|mp4|animated graphics|screen record*|visual generation"""),

    ("entertainment-sport", "Music, film, books, streaming, sport and events",
     """spotify|apple music|youtube music|soundcloud|last.fm|deezer|tidal|musicbrainz|discogs|genius|plex|jellyfin|emby|sonarr|radarr|lidarr|overseerr|jellyseerr|
     netflix|imdb|tmdb|letterboxd|trakt|tvmaze|twitch|anilist|myanimelist|mal|mangadex|goodreads|open library|openlibrary|hardcover|calibre|audible|audiobookshelf|kindle|ticketmaster|eventbrite|
     seatgeek|songkick|espn|nba|nfl|mlb|nhl|fifa|premier league|formula 1|f1|openf1|bbc|marvel|tvdb|qbittorrent|transmission|roon|sonos|songsterr|bandsintown|betfair|sportradar|
     fantasy football|fantasy premier league|fpl|balldontlie|kodi|stremio|navidrome|comic vine|setlist|swapi|star wars|weread|epub|spond|thesportsdb|multiviewer|sportsdata.io|npr""",
     """music|song|songs|playlist|lyrics|movie|movies|film|films|tv show*|tv|television|anime|manga|comic|comics|book|books|ebook|audiobook|library catalog|streaming service|media server|sport|sports|football|soccer|basketball|
     baseball|cricket|tennis|golf|racing|hockey|match prediction*|betting|sportsbook|odds|concert|concerts|event tickets|tickets|celebrity|entertainment|artist|album|torrent|radio|museum|joke|jokes|trivia|quotes|fun facts|
     live event*|theater|festival|fixtures|league|horse racing|esports|novel*|riddle*"""),

    ("gaming", "Games, engines and virtual worlds",
     """minecraft|unity|unity3d|unreal|unreal engine|steam|roblox|godot|chess|lichess|chess.com|pokemon|pokémon|pokeapi|runescape|dota|dota 2|opendota|league of legends|riot games|valorant|
     fortnite|factorio|world of warcraft|warcraft|elden ring|dungeons and dragons|dungeons & dragons|d&d|dnd|foundry vtt|gamemaker|phaser|cocos|cocos creator|mtg|magic: the gathering|scryfall|bungie|destiny|igdb|playstation|xbox|
     psn|playstation network|nintendo|tekken|balatro|sudoku|vrchat|eve online|path of exile|genshin|pygame|aseprite|taptap|playfab|gameye|amiibo|mineskin|tic-tac-toe|tic tac toe|commodore 64|c64|game boy|romm""",
     """game|games|gaming|game engine|game development|gamedev|video game|player|board game|tabletop|rpg|dungeon|sprite|npc|multiplayer|puzzle|wordle|poker|arcade|virtual world"""),

    ("science-research", "Papers, biology, chemistry, mathematics and scientific computing",
     """arxiv|pubmed|biorxiv|medrxiv|semantic scholar|google scholar|openalex|crossref|europe pmc|scopus|wolfram|wolframalpha|wolfram alpha|mathematica|matlab|octave|sympy|sagemath|lean|lean 4|coq|isabelle|z3|
     uniprot|alphafold|pdb|rdkit|pubchem|chembl|ensembl|ncbi|blast|gget|bioconductor|scanpy|gromacs|lammps|nasa|nasa.gov|astropy|simbad|jpl|materials project|r statistics|rstudio|stata|spss|
     openneuro|kegg|reactome|string-db|opentargets|gnomad|latex|overleaf|morphemeris|drand|qiskit|quantum|comsol|ansys|openfoam|simulink|kaggle|zenodo|dryad|figshare|cern|gbif|inaturalist|bgpt|bridgedb|rosetta|pyrosetta|posit|filter data structure*|life cycle assessment|tiangong lca|opengenes""",
     """research paper|research papers|academic|scholar|scholarly|scientific|science|bioinformatic*|genom*|gene|genes|protein|chemistr*|chemical|molecul*|physics|mathemat*|math|theorem|proof assistant|simulation|
     citation|bibliograph*|dataset|datasets|statistics|astronom*|astrophysic*|space|telescope|biology|biological|neuroscience|materials science|transcriptomics|single-cell|literature review|literature search|
     symbolic|numerical|optimization solver|solver|linear programming|laboratory|lab|species|biodiversity|ecology|geology|seismic|papers|journal article|preprint|peer review|computational|equation|philosophy|humanities|longevity|aging"""),

    ("iot-industry", "Smart home, devices, robotics, energy and industry",
     """home assistant|homekit|hue|philips hue|tuya|smartthings|zigbee|z-wave|esphome|esp32|esp rainmaker|espressif|arduino|raspberry pi|micropython|mqtt|node-red|modbus|opc ua|opc-ua|opcua|plc|siemens|tia portal|beckhoff|twincat|bacnet|ros|ros2|
     robotics|octoprint|bambu|bambu lab|klipper|prusa|dji|unifi protect|frigate|nest|ecobee|tesla|smartcar|homey|openhab|thingsboard|entso-e|gridcarbon|solaredge|enphase|enlighten|shelly|tasmota|roborock|roomba|dyson|
     segger|j-link|stm32|platformio|openocd|flipper zero|flipper|john deere|supos|ignition scada|kepware|niagara|openems|victron|octopus energy|govee|wled|lifx|kasa|switchbot|evercam|cambase|aqara|iobroker|plugwise|rhombus|homegraph|avala|codesys|opto22.com|sasportal|octoeverywhere|3d printer|gnu radio""",
     """iot|sensor|sensors|robot|robots|robotic|hardware|embedded system*|embedded device*|smart home|home automation|serial port|drone|drones|firmware|microcontroller|3d printer|3d printing|cnc|industrial|manufacturing|factory|scada|
     energy|electricity|power grid|solar|battery|carbon|emissions|utility meter|smart meter|predictive maintenance|agriculture|farm|farming|crop|construction|building management|hvac|thermostat|camera|surveillance|gpio|bluetooth|
     ble|usb|oscilloscope|appliance|smart device|digital twin|mining|oil and gas|water quality|sustainability|lidar"""),

    ("lifestyle", "Food, home, family, faith and astrology",
     """bigoven|spoonacular|themealdb|mealie|tandoor|yummly|cocktaildb|untappd|vivino|opentable|resy|yelp|foursquare|zomato|swiggy|uber eats|openfoodfacts|open food facts|paprika|supertoinette|
     bazi|tarot|quran|bible|sefaria|torah|hadith|geni|familysearch|gramps|ancestry|wikitree|tinder|petfinder|bring!|grocy|whisky|homebox|boikot|perfume|fragrance""",
     """recipe|recipes|cooking|restaurant|restaurants|food|meal|meals|menu|grocery|groceries|drink|wine|beer|coffee|cocktail|astrology|horoscope|zodiac|birth chart|i ching|numerology|fortune|feng shui|
     religio*|prayer|scripture|church|spiritual*|meditation|genealogy|family|parenting|baby|pet|pets|dog|cat|gardening|garden|plant|plants|wedding|dating|fashion|outfit|beauty|skincare|gift|hobby|household|home improvement|personal life|lunar calendar|holiday|holidays|almanac"""),

    ("automation-integration", "Workflow automation, event streams and app integration",
     """zapier|n8n|make.com|ifttt|pipedream|workato|tray.io|activepieces|windmill|kestra|temporal|composio|paragon|merge.dev|nango|kafka|confluent|rabbitmq|nats|pulsar|pubsub|pub/sub|eventbridge|mulesoft|boomi|celigo|
     cenit|flowcore|power automate|uipath|automation anywhere|blue prism|retool|appsmith|budibase|trigger.dev|inngest|hookdeck|svix|apache camel|apache nifi|nifi|google apps script|apps script|dify|flowise|langflow|coze|conductor|relay.app|unified.to|apideck|truto|integration.app|momen|zion|functorz|veyrax|googleapis.com-integrations|orkesflow|kickflow|unipile|hookbase""",
     """workflow automation|automate workflow*|automation platform|ipaas|integration platform|webhook|webhooks|event stream*|message queue|message broker|event-driven|cron|scheduled task*|scheduler|job scheduler|rpa|
     low-code|no-code|nocode|connectors|third-party integration*|unified api|automation|automations|workflow|workflows|data integration|sync data|human approval*|approval workflow*|webhook relay|webhook proxy"""),

    ("system-control", "Shells, SSH, files, desktops and mobile devices",
     """ssh|bash|zsh|powershell|tmux|iterm|iterm2|wezterm|kitty|applescript|apple shortcuts|shortcuts|siri|hammerspoon|raycast|alfred|adb|android|harmonyos|ios simulator|simulators|windows|macos|linux|systemd|desktop commander|
     everything search|desktop history|screenpipe|omniparser|autohotkey|xdotool|vnc|rdp|teamviewer|anydesk|rclone|rsync|sftp|ftp|webdav|smb|mobai|mobile mcp|uiautomator|wsl|pyautogui|finder|clipboard|ghostty|winget|chocolatey|cua|ahk""",
     """shell|shell command|shell commands|command line|command-line|terminal|terminals|run command*|execute command*|remote server|remote command|filesystem|file system|file operation*|file manage*|file search|local files|files|file|directory|directories|folder|
     desktop|desktop automation|desktop control|computer use|computer control|gui|gui automation|ui automation|mouse|keyboard|screen|screen capture|window management|windows server|process management|processes|operating system|system administration|
     system information|system info|mobile device|mobile automation|phone control|device control|clipboard|app automation|simulator|emulator|disk|backup|registry key|arbitrary commands|printer|printing|printers"""),

    ("knowledge-memory", "RAG, embeddings, knowledge graphs and agent memory",
     """mem0|zep|graphiti|letta|memgpt|cognee|graphlit|llamacloud|llamaindex|ragflow|notebooklm|vectorize|ragie|supermemory|basic memory|memorymesh|hindsight|graphrag|lightrag|memnote|splicr|inkeep|kapa|contextual ai|
     needle|pinecone assistant|memvid|memory bank|mnemosyne|engram|dewey|codemem|rememberizer|agentmemory|glean|agentrag|discoveryengine|mara|memoryplugin|memorylane|remembra""",
     """memory|agent memory|persistent memory|long-term memory|knowledge graph|knowledge base|knowledge management|embedding|embeddings|semantic search|semantic memory|rag|retrieval|retrieval-augmented|vector search|recall|hybrid search|ontology|
     zettel*|second brain|context management|context window|context compression|context engineering|bm25|cross-session|remember|remembers|session context|knowledge hub|document retrieval|document search|chunking|persistent context|shared context|persistent memory layer|cognitive memory|chat history compression|ai memory"""),

    ("language", "Translation, dictionaries and language analysis",
     """deepl|google translate|wiktionary|wordnet|merriam-webster|oxford dictionaries|languagetool|grammarly|jisho|datamuse|lingvanex|smartcat|memsource|systran|wordsapi|linguee|languagelayer|text-processing""",
     """translate|translates|translation|translator|dictionary|grammar|spelling|spell check*|proofread*|thesaurus|language detection|language learning|vocabulary|pronunciation|linguistic*|sentiment|sentiment analysis|text analysis|natural language processing|nlp|
     humanizer|humanize|readability score|plagiarism|writing style|rhyme|localisation|localization|transliterat*|multilingual|idiom"""),

    ("utilities", "Time, calculators, converters, short links and random values",
     """bitly|tinyurl|short.io|linkshrink|dub.co|qrcode|wolfram units|pandoc|markitdown|abacus|shithub""",
     """calculator|calculate|calculation|arithmetic|unit conversion|unit converter|converter|convert|conversion|current time|current date|time zone|date and time|datetime|time|clock|countdown|timer|stopwatch|random number*|random|dice|uuid|hash|base64|
     qr code|qr|barcode|url shorten*|short link*|short url|shortener|file format|file conversion|file merg*|compress|zip|json format*|json|yaml|cron expression|text utilit*|string manipulation|counter|word count|checksum|echo|utility|utilities|util"""),

    ("search-web", "Search engines, news and general lookup",
     """google search|brave search|brave|bing|duckduckgo|perplexity|tavily|exa|kagi|searxng|serpapi|serper|searchapi|you.com|algolia|wikipedia|wikidata|newsapi|gdelt|the guardian|new york times|nytimes|nyt|baidu|yandex|naver|metaso|bocha|linkup|
     feedly|freshrss|miniflux|google news|google trends|facecheck|dbpedia|reuters|associated press|quark search|zhipu search|parallel.ai|valyu""",
     """search engine|web search|internet search|online search|news|news aggregat*|headline|headlines|rss|rss feed|feed reader|atom feed|deep research|web research|encyclopedia|fact-check*|fact check*|reverse image search|search results|trending|trends|journalism|article|articles|real-time search|search the web|search"""),

    ("ai-agents", "Models, prompts, agent frameworks and orchestration",
     """openai|chatgpt|gpt|gpt-4|gpt-5|anthropic|claude code|gemini|gemini cli|codex|grok|deepseek|mistral|cohere|groq|openrouter|ollama|lm studio|lmstudio|llama.cpp|vllm|litellm|hugging face|huggingface|langchain|langgraph|crewai|autogen|openai agents|bedrock|
     vertex ai|together ai|fireworks|cerebras|sambanova|qwen|kimi|moonshot|glm|zhipu|minimax m2|nvidia nim|mlflow|weights & biases|wandb|comet|opik|braintrust|promptfoo|ragas|openclaw|a2a|agent2agent|erc-8004|claude desktop|copilot studio|perplexity ai|aleph alpha|claude|sagemaker|modal|copilot|taskmaster|task master|spec kit|gotohuman|rapidata|scorecard|clearml|zenml|gemsuite|unichat|zai|z.ai|aigne|fabric ai|quickchat|paperclip|agentick|claudexor|loopctl|fidensa|musubix|katashiro|memberjunction|think tool|inner monologue|poe code|tryaii|human-use""",
     """agent|agents|agentic|multi-agent|subagent*|sub-agent*|agent orchestrat*|orchestrat*|llm|llms|large language model*|language model|prompt|prompts|prompt engineering|prompt library|fine-tun*|inference|reasoning|chain-of-thought|chain of thought|sequential thinking|thinking|
     structured thinking|second opinion|model routing|model router|swarm|machine learning|ml model*|neural network|deep learning|model training|hyperparameter|ai model*|ai assistant|ai gateway|evaluation|evals|benchmark|human-in-the-loop|human in the loop|agent-to-agent|
     agent skill*|skills|persona|personas|chatbot|token-efficient|token optimization|token saving*|council|debate|brainstorm*|decision|decisions|self-improv*|ask the user|artificial intelligence|collective intelligence|fabric patterns|ai patterns|scratchpad|computer vision|cognitive services|mentor*|advisor*"""),
]

FALLBACK = ("other", "Everything not yet classified")

#: Old names that scripts and saved snapshots may still use.
RENAMED = {"iot-hardware": "iot-industry"}

CATEGORIES: dict[str, str] = {cid: desc for cid, desc, _, _ in CATEGORY_RULES}
CATEGORIES[FALLBACK[0]] = FALLBACK[1]

#: Words on so many entries that they say little about any of them, and product
#: names that are also ordinary words. They count for much less.
_WEAK = frozenset(w.strip() for w in """
agent|agents|agentic|llm|llms|prompt|prompts|claude|claude code|claude desktop|copilot|codex|gemini|gemini cli|chatgpt|gpt|openai|anthropic|
search|file|files|code|coding|documentation|developer|developers|package|time|json|convert|converter|conversion|random|report|
workflow|workflows|automation|skills|reasoning|inference|thinking|decision|decisions|stdio|mcp tool|mcp tools|mcp client|mcp clients|mcp servers|
typescript|javascript|rust|golang|react|git|github|npm|secure|oauth|authentication|authorization|identity|risk|
chat|messages|conversation|customer|customers|business|products|feedback|task|tasks|document|documents|markdown|planning|
html|fetch|fetching|components|script|testing|network|domain|map|place|places|location|address|log|logs|trace|monitor|desktop|windows|linux|macos|
study|course|transaction|trade|pay|deploy|deployment|cloud|container|cluster|hooks|mcp implementation|
office|collaborat*|statistics|space|lab|plant|gift|family|cat|dog|drink|fortune|law|laws|art|creative|social|threads|
teams|box|things|square|render|wise|mercury|clay|sage|tempo|height|outline|craft|bear|pocket|otto|lever|phrase|bird|crisp|drift|
tally|adjust|hex|omni|segment|heap|needle|lean|blast|exa|brave|jupiter|flux|fal|zoo|ton|tron|sui|shortcut|backlog|spring|swift|swap|
expo|ghost|payload|hugo|clerk|opa|zap|dune|fred|ups|train|car|bus|ride|driver|bike|trip|line|apollo|front|copper|twenty|monday|instantly|
image|images|video|audio|voice|screen|directory|compute|permit|vote|voting|contacts|contract|contracts|charts|chart|player|book|books|
dashboard|analytics|tracing|metric|metrics|forms|design|jobs|proxy|registry|memory|files|repository|repositories|sdk|skills|colors|
backend|frontend|sandbox|hash|echo|brand|agenda|trends|trending|article|articles|quotes|decision|event stream*|openapi|scheduling|scheduler|
modal|kick|dart|moz|mal|epo|imf|ros|target.com|nest|plane.so|linear|bruno|conductor|relay.app|temporal|recall|remember|ledger|visa|yield farming|
googleapis.com|doit|consul|dolt|aha|twist|uniform|remix|mantis|onyx|harmonica|flora|metronome|stellar|grep|zion|recorder|requirement*|unipile|alchemy|chkp|bsc|jj|mara|rosetta|gremlin|licensing|.net|radio|clarity|domo|mural|slab|capacities|signal messenger|matrix|switch|address validation|hive|druid|phoenix arize|triton|loki|comet|opik|swarm|council|debate
""".replace("\n", "").split("|") if w.strip())

NAME, OPENING, REST = 4.0, 2.0, 1.0      # where a match was found
OPENING_LENGTH = 90                      # characters
WEAK_FACTOR = 0.3
WEAK_LIMIT = 1.8                         # all weak words together, less than one real one
TAG = 2.0                                # a keyword given by the publisher
ENOUGH = 0.3                             # below this, an entry stays in `other`

#: Categories used by the APIs.guru directory, for entries that came from it.
PUBLISHER_TAGS = {
    "financial": "finance-payments", "payment": "finance-payments",
    "ecommerce": "ecommerce", "cloud": "cloud-infra", "hosting": "cloud-infra",
    "backend": "cloud-infra", "developer_tools": "dev-tools",
    "open_data": "government-law", "security": "security",
    "monitoring": "observability", "analytics": "analytics-bi",
    "storage": "data-stores", "media": "media-design", "photo": "media-design",
    "email": "communication", "messaging": "communication",
    "telecom": "communication", "social": "social-media", "search": "search-web",
    "location": "location-weather", "weather": "location-weather",
    "transport": "travel-transport", "iot": "iot-industry",
    "machine_learning": "ai-agents", "text": "language",
    "collaboration": "productivity", "time_management": "productivity",
    "project_management": "productivity", "customer_relation": "crm-sales",
    "marketing": "crm-sales", "forms": "crm-sales",
    "enterprise": "business-operations", "education": "education",
    "entertainment": "entertainment-sport", "tools": "utilities",
}


def _words(block: str) -> list[str]:
    return [w for w in (re.sub(r"\s+", " ", x).strip() for x in block.split("|")) if w]


def _pattern(words: Iterable[str]) -> re.Pattern[str]:
    parts = []
    for w in sorted(set(words), key=len, reverse=True):
        stem = w.endswith("*")
        body = re.escape(w.rstrip("*")).replace(r"\ ", r"[\s_-]+").replace(r"\-", r"[\s_-]?")
        parts.append(body + (r"[a-z]*" if stem else r"(?:s|es)?" if w[-1].isalpha() else ""))
    return re.compile(r"(?<![a-z0-9])(?:" + "|".join(parts) + r")(?![a-z0-9])")


def _key(text: str) -> str:
    return re.sub(r"[\s_-]+", " ", text)


_RULES = [(cid, _pattern(_words(names) + _words(terms)))
          for cid, _desc, names, terms in CATEGORY_RULES]
_STRONG_NAMES = [_pattern(w for w in _words(names) if w not in _WEAK)
                 for _cid, _desc, names, _terms in CATEGORY_RULES]
_WEAK_RX = _pattern(_WEAK)
_NOISE = re.compile(r"<[^>]+>|https?://\S+|\bmcp[-_ ]servers?\b(?= for)")


def _clean(text: str) -> str:
    return _NOISE.sub(" ", text).lower()


def scores(name: str, description: str = "", tags: Iterable[str] = ()) -> dict[str, float]:
    """The evidence for each category, for anyone who asks why."""
    # "GoogleTasks" in a name is also read as "Google Tasks".
    name = _clean(f"{name} | {re.sub(r'(?<=[a-z])(?=[A-Z][a-z])', ' ', name)}")
    description = _clean(description)
    tags = [str(t).lower() for t in tags]
    out: dict[str, float] = {}
    for (cid, rx), strong in zip(_RULES, _STRONG_NAMES):
        best: dict[str, float] = {}
        weak: dict[str, float] = {}
        for text, offset_matters, weight in ((name, False, NAME), (description, True, REST),
                                             (" | ".join(tags), False, TAG)):
            for m in rx.finditer(text):
                w = OPENING if offset_matters and m.start() < OPENING_LENGTH else weight
                word, kind = _key(m.group()), best
                if _WEAK_RX.fullmatch(m.group()):
                    w, kind = w * WEAK_FACTOR, weak
                elif strong.fullmatch(m.group()):
                    w *= 1.5
                kind[word] = max(kind.get(word, 0.0), w)
        hinted = sum(TAG for t in set(tags) if PUBLISHER_TAGS.get(t) == cid)
        total = sum(best.values()) + min(sum(weak.values()), WEAK_LIMIT) + hinted
        if total:
            out[cid] = total
    return out


def classify(name: str, description: str = "", tags: Iterable[str] = ()) -> str:
    """One primary category: the best supported, or `other` with no support."""
    found = scores(name, description, tags)
    if not found:
        return FALLBACK[0]
    top = max(found.values())
    return next(c for c in CATEGORIES if found.get(c) == top) if top >= ENOUGH else FALLBACK[0]


#: Weak as evidence, since so many entries mention them, but clear in a name.
_CLEAR_IN_A_NAME = {"github", "openai", "brave", "exa", "linear", "temporal", "npm", "gemini"}


def product_names(category: str) -> list[tuple[str, re.Pattern[str]]]:
    """Its product names, without those that are also ordinary words."""
    names = next(n for cid, _d, n, _t in CATEGORY_RULES if cid == category)
    return [(w, _pattern([w])) for w in _words(names)
            if w not in _WEAK or w in _CLEAR_IN_A_NAME]


def current(category: str) -> str:
    """The name a category has now, if it had another before."""
    return RENAMED.get(category, category)


def describe(category: str) -> str:
    return CATEGORIES.get(current(category), FALLBACK[1])


__all__ = ["classify", "scores", "current", "describe", "product_names", "CATEGORIES", "CATEGORY_RULES",
           "PUBLISHER_TAGS", "FALLBACK"]
