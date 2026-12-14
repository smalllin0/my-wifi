# my-wifi

## 主要是用于连接wifi的

## 配网（EnterConfigMode）

进入配网时依次做四件事：

1. `StartAccessPoint()` —— 起 SoftAP（默认 SSID `wifi-XXXX`，静态 IP `192.168.4.1`）；
2. DHCP 下发（`ConfigureApDhcp`）—— 把本机设为客户端拿到的 **DNS**，并下发
   **门户地址**（option 114）；不开这两项，域名劫持和自动跳转都不会生效；
3. 本地 DNS 劫持（`CONFIG_MY_WIFI_LOCAL_DNS`，默认开）—— 依赖 `my-dns`，
   把任何域名的 A 查询都应答成 `192.168.4.1`；
4. `StartWebServer()` —— 配置页，**80 明文端口永远存在**（`CONFIG_ENABLE_HTTPS`
   只是额外再加一个 443）。

### 自动弹出配置页（Captive Portal）依赖三件事

| 环节 | 做什么 | 缺了会怎样 |
|---|---|---|
| DHCP option 6 | 告诉客户端"DNS 就是我" | 客户端沿用上家的 DNS，劫持的域名没人来查 |
| UDP 53 应答 | 任意域名 → `192.168.4.1` | 探测域名解析失败，系统判"无网络"，不弹窗 |
| HTTP 80 + 302 | 未匹配路径一律 `302 → http://192.168.4.1/` | 探测连不上，只显示"无 Internet"，不弹登录页 |

探测请求都是明文 HTTP，且系统登录页浏览器（CNA）不信任自签证书 —— 所以**只有 443
的配置页无法触发跳转**。`/generate_204`、`/hotspot-detect.html`、`/connecttest.txt`
这类路径全部由 `onNotFound` 的 302 兜住；千万不要对 `/generate_204` 回 204，那等于
告诉系统"网络正常"。

DNS 起不来只会打一条 WARN，不会拦住配置页（用户仍可手动打开 `http://192.168.4.1/`）。

未进入门户的那台 443 服务**不再自己维护 404 页面**：未匹配路径由 `my-asyncwebserver`
统一兜底，发它内嵌的 404 页（客户端不接受 gzip 时退回纯文本）。组件只内嵌
`index.html.gz` 和 `done.html.gz` 两个页面。

`Stop()` 里依次 `MyDNS::Destroy()` → 关闭 HTTP/HTTPS 服务器 → 关 WiFi。

要求 `CONFIG_LOCAL_DNS_ANSWER_IP` 与 AP 网关一致（都是 `192.168.4.1`），不一致时
配网启动阶段会打一条 WARN 提示。

关掉 `配网时启动本地 DNS 劫持` 后，运行时不再启动 DNS、源码也不再引用
`my_dns.h`；但**构建依赖仍然存在**：IDF 的需求预扫描阶段读不到 Kconfig 值，
条件式的 `REQUIRES` 会在预扫描时被漏掉，导致真编译时找不到头文件，所以
`my-dns` 必须无条件列在 `CMakeLists.txt` 的 `REQUIRES` 里。

`my-dns` 已作为独立组件发布（`smallin/my-dns`），`idf_component.yml` 里声明了
`^0.1.0` 依赖；从注册表安装 `my-wifi` 时会自动拉到它，无需手动拷贝。

## todo功能
1. 还需要改进进入配置模式的方式;
