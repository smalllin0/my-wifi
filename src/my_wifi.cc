#include "my_wifi.h"
#include "aw/HttpServer.h"   
#include "esp_event.h"
#include "esp_wifi_default.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include <algorithm>
#include "esp_mac.h"
#include "lwip/ip4_addr.h"

#if CONFIG_MY_WIFI_LOCAL_DNS
#include "my_dns.h"
#endif

#define TAG "MyWifi"

/* ---- 事件组位定义 ---- */
#define WIFI_CONNECTED_BIT      BIT0    // 已获取 IP，连接成功
#define WIFI_FAIL_BIT           BIT1    // 配置模式下连接失败
#define SSID_VECTOR_FREE_BIT    BIT2    // scan_result_ 向量空闲，可写入/读取

// ============================================================
// 构造 / 析构
// ============================================================

/// @brief 构造 MyWifi：初始化事件组，加载 NVS 中的高级配置。
MyWifi::MyWifi()
    : storage_("Wifi")   // 字段元数据由 reflect_cpp 从 WifiAuth 自动推导
{
    event_group_ = xEventGroupCreate();
    xEventGroupSetBits(event_group_, SSID_VECTOR_FREE_BIT);

    MyNVS nvs("wifi", NVS_READWRITE);
    nvs.read("max_tx_power", max_tx_power_);
    nvs.read("remember_bssid", remember_bssid_);
    nvs.read("default_ssid", default_ssid_);
}

/// @brief 析构：停止 WiFi 并释放事件组。
MyWifi::~MyWifi()
{
    Stop();
    vEventGroupDelete(event_group_);
}

// ============================================================
// 启停
// ============================================================

/// @brief 初始化协议栈、注册事件处理器、启动 STA 模式与扫描定时器。
void MyWifi::Start()
{
    // 初始化 TCP/IP 协议栈
    ESP_ERROR_CHECK(esp_netif_init());

    esp_err_t loop_err = esp_event_loop_create_default();
    if (loop_err != ESP_OK && loop_err != ESP_ERR_INVALID_STATE) {
        ESP_ERROR_CHECK(loop_err);
    }

    // 注册 WiFi / IP 事件处理器
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT,
                                                        ESP_EVENT_ANY_ID,
                                                        &MyWifi::WifiEventHandler,
                                                        this,
                                                        &instance_any_id_));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT,
                                                        IP_EVENT_STA_GOT_IP,
                                                        &MyWifi::IpEventHandler,
                                                        this,
                                                        &instance_got_ip_));

    // 创建默认 STA 网络接口并初始化 WiFi
    station_if_ = esp_netif_create_default_wifi_sta();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    cfg.nvs_enable = false;                 // 使用本组件的 NVS 管理，禁用 WiFi 驱动自带 NVS
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_start());
    if (max_tx_power_ != 0) {
        ESP_ERROR_CHECK(esp_wifi_set_max_tx_power(max_tx_power_));
    }

    // 初始化扫描定时器：非连接状态下定期触发扫描
    esp_timer_create_args_t timer_args = {
        .callback = [](void* arg) {
            auto* self = (MyWifi*)arg;
            if (!self->is_connecting_) {
                esp_wifi_scan_start(nullptr, false);
            }
        },
        .arg = this,
        .dispatch_method = ESP_TIMER_TASK,
        .name = "WiFiScanTimer",
        .skip_unhandled_events = true
    };
    ESP_ERROR_CHECK(esp_timer_create(&timer_args, &timer_scan_));
}

/// @brief 停止定时器、注销事件处理器、关闭 WiFi 协议栈并释放网络接口。
void MyWifi::Stop()
{
    // 先停本地 DNS：它会同步切到 tcpip 线程摘 pcb，
    // 必须在 WiFi / netif 还活着的时候做。Destroy 连单例一起释放，
    // 下次进配网模式时 GetInstance() 会自动重建。
#if CONFIG_MY_WIFI_LOCAL_DNS
    MyDNS::Destroy();
#endif

    // 关网页服务：delete 内部会 End()（关监听 + 等连接归池），
    // 同样必须在 WiFi / netif 还活着的时候做。
    if (http_server_ != nullptr) {
        delete http_server_;
        http_server_ = nullptr;
    }
    if (server_ != nullptr) {
        delete server_;
        server_ = nullptr;
    }

    if (timer_scan_ != nullptr) {
        esp_timer_stop(timer_scan_);
        esp_timer_delete(timer_scan_);
        timer_scan_ = nullptr;
    }

    // 注销事件处理器
    if (instance_any_id_ != nullptr) {
        ESP_ERROR_CHECK(esp_event_handler_instance_unregister(WIFI_EVENT, ESP_EVENT_ANY_ID, instance_any_id_));
        instance_any_id_ = nullptr;
    }
    if (instance_got_ip_ != nullptr) {
        ESP_ERROR_CHECK(esp_event_handler_instance_unregister(IP_EVENT, IP_EVENT_STA_GOT_IP, instance_got_ip_));
        instance_got_ip_ = nullptr;
    }

    // 关闭并反初始化 WiFi 驱动
    ESP_ERROR_CHECK(esp_wifi_stop());
    ESP_ERROR_CHECK(esp_wifi_deinit());

    if (station_if_ != nullptr) {
        esp_netif_destroy(station_if_);
        station_if_ = nullptr;
    }
}

// ============================================================
// 状态查询
// ============================================================

/// @brief 查询 STA 是否已连接（已获得 IP）。
bool MyWifi::IsConnected()
{
    return xEventGroupGetBits(event_group_) & WIFI_CONNECTED_BIT;
}

/// @brief 获取当前连接 AP 的通信信道。
uint8_t MyWifi::GetChannel()
{
    wifi_ap_record_t ap_info;
    ESP_ERROR_CHECK(esp_wifi_sta_get_ap_info(&ap_info));
    return ap_info.primary;
}

/// @brief 获取当前连接 AP 的信号强度（RSSI）。
int8_t MyWifi::GetRssi()
{
    wifi_ap_record_t ap_info;
    ESP_ERROR_CHECK(esp_wifi_sta_get_ap_info(&ap_info));
    return ap_info.rssi;
}

/// @brief 等待 STA 连接建立。
/// @param timeout_ms 超时时间（毫秒）
/// @return 连接成功返回 true，超时返回 false
bool MyWifi::WaitForConnected(int timeout_ms)
{
    auto bits = xEventGroupWaitBits(event_group_, WIFI_CONNECTED_BIT, pdFALSE, pdFALSE,
                                    timeout_ms / portTICK_PERIOD_MS);
    return (bits & WIFI_CONNECTED_BIT) != 0;
}

// ============================================================
// 凭据管理
// ============================================================

/// @brief 保存 WiFi 凭据：SSID 已存在则覆盖，不存在则新增。
/// @return 保存成功返回 true
bool MyWifi::SaveAuth(const std::string& ssid, const std::string& passwd)
{
    WifiAuth wifi;
    strcpy(wifi.ssid, ssid.c_str());
    strcpy(wifi.passwd, passwd.c_str());
    auto ok = storage_.Upsert([&wifi](const WifiAuth& auth) {
        return strcmp(auth.ssid, wifi.ssid) == 0;
    }, wifi);
    #if CONFIG_PRINT_MYWIFI_DEBUG_INFO
        ESP_LOGW(TAG, "保存WiFi: %s, %s",ssid.c_str(), ok ? "成功": "失败");
    #endif
    return ok;
}

// ============================================================
// 事件处理
// ============================================================

/// @brief WiFi 事件分发处理器。
void MyWifi::WifiEventHandler(void* arg, esp_event_base_t event_base, int32_t event_id, void* event_data)
{
    auto* this_ = reinterpret_cast<MyWifi*>(arg);

    switch (event_id)
    {
      case WIFI_EVENT_STA_START:
        esp_wifi_scan_start(nullptr, false);
        if (this_->on_scan_begin_) {
            this_->on_scan_begin_();
        }
        break;

      case WIFI_EVENT_SCAN_DONE:
        this_->HandleScanResult();
        break;

      case WIFI_EVENT_STA_CONNECTED:
        // 这里不能置 WIFI_CONNECTED_BIT：该位表示"已拿到 IP"，
        // 只能由 IpEventHandler 置位。链路建立（STA_CONNECTED）到
        // DHCP 完成之间有几毫秒到几秒的空窗，若在此处置位，
        // WaitForConnected() / ConnectTo(block) 会提前返回成功，
        // 而 ip_address_ 还是空的（表现为 http:/// ）。
        break;

      case WIFI_EVENT_STA_DISCONNECTED:
        this_->HandleDisconnected();
        break;

      #if CONFIG_PRINT_MYWIFI_DEBUG_INFO
        case WIFI_EVENT_AP_STACONNECTED:
        case WIFI_EVENT_AP_STADISCONNECTED:
        auto* event = reinterpret_cast<wifi_event_ap_staconnected_t*>(event_data);
            ESP_LOGI(TAG, "Station " MACSTR " %s, AID=%d",
                        MAC2STR(event->mac),
                        (event_id == WIFI_EVENT_AP_STACONNECTED) ? "joined" : "left",
                        event->aid);
            break;
      #endif
    }
}

// ============================================================
// 扫描与连接
// ============================================================

/// @brief 扫描完成处理：按默认 SSID / RSSI 排序，匹配已保存凭据并生成连接队列。
void MyWifi::HandleScanResult()
{
    uint16_t ap_num = 0;
    esp_wifi_scan_get_ap_num(&ap_num);
    if (ap_num == 0) {
        if (config_mode_) esp_timer_start_once(timer_scan_, CONFIG_SCAN_INTERVAL * 1000000);
        return;
    }
    if (ap_num > CONFIG_MAX_SCAN_RESULTS) ap_num = CONFIG_MAX_SCAN_RESULTS;

    xEventGroupWaitBits(event_group_, SSID_VECTOR_FREE_BIT, pdTRUE, pdFALSE, portMAX_DELAY);

    // 堆不够时宁可让这一轮扫描作废，也不能让 vector 扩容的 new 失败：
    // 本工程编译时没有异常（CONFIG_COMPILER_CXX_EXCEPTIONS=n），
    // operator new 失败会经 __cxa_throw 直接 abort() —— 整机重启，
    // 而代价只是"这一轮的 AP 列表没拿到"。30 个 AP 约 3KB，
    // 在 TLS 握手（每连接约 31KB）叠加时很容易撞上。
    const size_t need = ap_num > scan_result_.capacity() ? (ap_num - scan_result_.capacity()) * sizeof(wifi_ap_record_t) : 0;
    if (need) {
        const size_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
        if (largest < need + 1024) {          // 留 1KB 余量给排序/日志
            ESP_LOGW(TAG, "scan result skipped: need %u B, largest block %u B",
                     static_cast<unsigned>(need), static_cast<unsigned>(largest));
            xEventGroupSetBits(event_group_, SSID_VECTOR_FREE_BIT);   // 必须还，否则配网页永久阻塞
            if (config_mode_) esp_timer_start_once(timer_scan_, CONFIG_SCAN_INTERVAL * 1000000);
            return;
        }
    }

    scan_result_.resize(ap_num);
    auto* data_ptr = scan_result_.data();
    esp_wifi_scan_get_ap_records(&ap_num, scan_result_.data());

    // 排序规则：默认 SSID 优先，其次按 RSSI 从强到弱
    std::sort(data_ptr, data_ptr + ap_num, [this](const wifi_ap_record_t& a, const wifi_ap_record_t& b) {
        if (default_ssid_ == (char*)a.ssid) return true;
        if (default_ssid_ == (char*)b.ssid) return false;
        return a.rssi > b.rssi;
    });

    if (config_mode_) {
        // 配置模式：仅刷新扫描列表，不主动连接
        esp_timer_start_once(timer_scan_, CONFIG_SCAN_INTERVAL * 1000000);
    } else {
        // 运行模式：匹配已保存凭据，构建连接队列
        if (storage_.GetUsed()) {
            storage_.ForeachReadOnly([this](const WifiAuth& auth) {
                auto it = std::find_if(scan_result_.begin(), scan_result_.end(),
                    [&auth](const wifi_ap_record_t& record) {
                        return strcmp(reinterpret_cast<const char*>(record.ssid), auth.ssid) == 0;
                    });
                if (it != scan_result_.end()) {
                    ESP_LOGI(TAG, "Found AP: %s, BSSID: %02x:%02x:%02x:%02x:%02x:%02x, RSSI: %d, Channel: %d, Authmode: %d",
                            (char*)it->ssid,
                            it->bssid[0], it->bssid[1], it->bssid[2], it->bssid[3], it->bssid[4], it->bssid[5],
                            it->rssi, it->primary, it->authmode);
                    WifiRecord record = {};
                    strcpy(reinterpret_cast<char*>(record.ssid), auth.ssid);
                    strcpy(reinterpret_cast<char*>(record.passwd), auth.passwd);
                    connect_queue_.push_back(record);
                }
                return false;   // 遍历全部已保存凭据
            });
        }

        if (connect_queue_.empty()) {
            ESP_LOGW(TAG, "WiFi连接： [ 失败 ]，无可用AP。");
            esp_timer_start_once(timer_scan_, 100000);
        } else {
            StartConnect();
        }
    }
    xEventGroupSetBits(event_group_, SSID_VECTOR_FREE_BIT);
}

/// @brief 断开事件处理：按重连策略尝试重连，或切换到队列中的下一个 AP。
void MyWifi::HandleDisconnected()
{
    xEventGroupClearBits(event_group_, WIFI_CONNECTED_BIT);

    if (config_mode_) {
        xEventGroupSetBits(event_group_, WIFI_FAIL_BIT);
        return;
    }

    if (reconnect_count_ < CONFIG_TRY_TO_CONNECT) {
        esp_wifi_connect();
        reconnect_count_++;
        ESP_LOGI(TAG, "Reconnecting %s (attempt %d/%d)",
                 ssid_.c_str(), reconnect_count_, CONFIG_TRY_TO_CONNECT);
        return;
    }

    if (!connect_queue_.empty()) {
        StartConnect();
        return;
    }

    ESP_LOGI(TAG, "No more AP to connect, wait for next scan");
    is_connecting_ = false;
    esp_timer_start_once(timer_scan_, CONFIG_SCAN_INTERVAL * 1000000);
}

/// @brief 从连接队列取出下一个 AP 并发起非阻塞连接。
void MyWifi::StartConnect()
{
    auto ap_record = connect_queue_.front();
    connect_queue_.erase(connect_queue_.begin());
    ssid_     = std::string(reinterpret_cast<char*>(ap_record.ssid));
    password_ = std::string(reinterpret_cast<char*>(ap_record.passwd));

    if (on_connect_) {
        on_connect_(ssid_);
    }

    ConnectTo(ssid_, password_, false);
}

/// @brief IP 获取事件处理：记录 IP、置位连接成功、清空连接队列与重连计数。
void MyWifi::IpEventHandler(void* arg, esp_event_base_t event_base, int32_t event_id, void* event_data)
{
    auto* this_ = reinterpret_cast<MyWifi*>(arg);
    auto* event = reinterpret_cast<ip_event_got_ip_t*>(event_data);

    char ip_addr[16];
    esp_ip4addr_ntoa(&event->ip_info.ip, ip_addr, sizeof(ip_addr));
    this_->ip_address_ = ip_addr;
    ESP_LOGI(TAG, "Got IP: %s", ip_addr);

    xEventGroupSetBits(this_->event_group_, WIFI_CONNECTED_BIT);
    if (this_->on_connected_) {
        this_->on_connected_(this_->ssid_);
    }
    this_->connect_queue_.clear();
    this_->connect_queue_.resize(0);
    this_->reconnect_count_ = 0;
}

// ============================================================
// 配置模式
// ============================================================

///@brief 进入配网：起 SoftAP（192.168.4.1）+ 本地 DNS 劫持 + 配置页，
///       内部是常驻循环，不会返回。本地 DNS 由 CONFIG_MY_WIFI_LOCAL_DNS 控制
void MyWifi::EnterConfigMode()
{
    if (!timer_scan_) {
        ESP_LOGE(TAG, "配置模式启动： 失败");
        return;
    }
    config_mode_ = true;

    StartAccessPoint();

    // 配网劫持：先把 DNS 起起来，客户端连上 AP 后无论访问什么域名
    // 都会解析到本机，才能自动弹出 / 打开配置页。
    // 放在 Web 服务器之前：DNS 起不来只是影响体验，不该拦住配置页。
#if CONFIG_MY_WIFI_LOCAL_DNS
    if (!MyDNS::GetInstance().Begin()) {
        ESP_LOGW(TAG, "本地 DNS 启动失败，用户需要手动打开 http://192.168.4.1/");
    } else if (ap_if_ != nullptr) {
        // 应答地址必须等于 AP 网关，否则客户端被解析到一个没有配置页的 IP
        esp_netif_ip_info_t ap_ip{};
        if (esp_netif_get_ip_info(ap_if_, &ap_ip) == ESP_OK) {
            const uint8_t* a = MyDNS::GetInstance().AnswerIp();
            if (memcmp(a, &ap_ip.ip.addr, 4) != 0) {
                ESP_LOGW(TAG, "DNS 应答地址 %u.%u.%u.%u 与 AP 网关不一致，"
                              "检查 CONFIG_LOCAL_DNS_ANSWER_IP",
                         a[0], a[1], a[2], a[3]);
            }
        }
    }
#endif

    StartWebServer();

    // 常驻主循环（由外部任务决定何时退出）
    while (true) {
        vTaskDelay(pdMS_TO_TICKS(1000 * 10));
    }
}

/// @brief 启动 SoftAP 与 STA 扫描，加载 NVS 中的高级配置。
void MyWifi::StartAccessPoint()
{
    ESP_LOGI(TAG, "Starting AP mode");

    xEventGroupClearBits(event_group_, WIFI_CONNECTED_BIT);

    // 先停掉已有 STA 连接
    esp_wifi_stop();

    // 切换到 AP+STA 模式
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));

    if (ap_ssid_.empty()) {
        SetApSsid("wifi");
    }

    // 配置 SoftAP
    wifi_config_t ap_config = {};
    strncpy((char*)ap_config.ap.ssid, ap_ssid_.c_str(), sizeof(ap_config.ap.ssid) - 1);
    ap_config.ap.ssid_len        = ap_ssid_.length();
    ap_config.ap.channel         = 1;
    ap_config.ap.authmode        = WIFI_AUTH_OPEN;
    ap_config.ap.max_connection  = 4;
    ap_config.ap.beacon_interval = 100;
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_config));

    // 配置 STA 用于扫描（不主动连接）
    wifi_config_t sta_config = {};
    sta_config.sta.scan_method        = WIFI_ALL_CHANNEL_SCAN;
    sta_config.sta.sort_method        = WIFI_CONNECT_AP_BY_SIGNAL;
    sta_config.sta.threshold.rssi     = -127;
    sta_config.sta.threshold.authmode = WIFI_AUTH_OPEN;
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_config));

    // 创建默认 AP 网络接口并设置静态 IP（192.168.4.1/24）
    if (ap_if_ == nullptr) {
        ap_if_ = esp_netif_create_default_wifi_ap();
    }

    // 每次都重设一遍：ap_if_ 复用时（再次进配网）也要保证 IP / DHCP 下发项一致
    esp_netif_ip_info_t ip_info;
    IP4_ADDR(&ip_info.ip,      192, 168, 4, 1);
    IP4_ADDR(&ip_info.gw,      192, 168, 4, 1);
    IP4_ADDR(&ip_info.netmask, 255, 255, 255, 0);
    esp_netif_dhcps_stop(ap_if_);
    esp_netif_set_ip_info(ap_if_, &ip_info);
    ConfigureApDhcp(ip_info);          // 必须在 dhcps_start 之前
    esp_netif_dhcps_start(ap_if_);

    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_LOGI(TAG, "AP started, SSID: %s", ap_ssid_.c_str());

    // 加载 NVS 中的高级配置
    MyNVS nvs("wifi", NVS_READWRITE);
    nvs.read("ota_url", ota_url_);
    nvs.read("remember_bssid", remember_bssid_);
    nvs.read("sleep_mode", sleep_mode_);
    if (ESP_OK == nvs.read("max_tx_power", max_tx_power_)) {
        ESP_LOGI(TAG, "WiFi max tx power from NVS: %d", max_tx_power_);
        ESP_ERROR_CHECK(esp_wifi_set_max_tx_power(max_tx_power_));
    } else {
        esp_wifi_get_max_tx_power(&max_tx_power_);
    }

    // 重启扫描
    if (timer_scan_ != nullptr) {
        esp_timer_stop(timer_scan_);
    }
    esp_wifi_scan_start(nullptr, false);
    ESP_LOGI(TAG, "AP mode ready, scanning started");
}

/// @brief 配置 AP 侧 DHCP 下发项：DNS = 本机、门户地址（option 114）
/// @note 必须在 esp_netif_dhcps_start() 之前调用：
///       esp_netif_dhcps_option(SET) 在 DHCP_STARTED 状态下直接返回
///       ESP_ERR_ESP_NETIF_DHCP_ALREADY_STARTED。
void MyWifi::ConfigureApDhcp(const esp_netif_ip_info_t& ip_info)
{
    if (ap_if_ == nullptr) return;

    char ip_str[16] = {0};
    esp_ip4addr_ntoa(&ip_info.ip, ip_str, sizeof(ip_str));

    // 1) 打开 DHCP 的 DNS 选项（option 6）。
    //    lwip 的 dhcps 默认 dhcps_dns = 0，**不下发任何 DNS**，
    //    客户端于是继续用上一次的 DNS（或走链路本地兜底），
    //    我们那个 53 端口的 DNS 服务根本不会有人来查 —— 劫持等于没做。
    uint8_t offer_dns = 1;
    esp_err_t err = esp_netif_dhcps_option(ap_if_, ESP_NETIF_OP_SET,
                                           ESP_NETIF_DOMAIN_NAME_SERVER,
                                           &offer_dns, sizeof(offer_dns));
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "DHCP DNS 选项打开失败: %s", esp_err_to_name(err));
    }

    // 2) DNS 服务器地址填本机
    esp_netif_dns_info_t dns = {};
    dns.ip.type = ESP_IPADDR_TYPE_V4;
    dns.ip.u_addr.ip4.addr = ip_info.ip.addr;
    err = esp_netif_set_dns_info(ap_if_, ESP_NETIF_DNS_MAIN, &dns);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "DHCP DNS 地址设置失败: %s", esp_err_to_name(err));
    }

    // 3) 门户地址（option 114，RFC 8910）：Android 11+ / iOS 14+ / Win11
    //    拿到就直接打开这个页面，不用等 probe 失败再弹。
    //    注意 lwip 只保存指针、**不拷贝**，所以这里必须是静态生命周期的缓冲。
    static char portal_uri[32] = {0};
    snprintf(portal_uri, sizeof(portal_uri), "http://%s/", ip_str);
    err = esp_netif_dhcps_option(ap_if_, ESP_NETIF_OP_SET,
                                 ESP_NETIF_CAPTIVEPORTAL_URI,
                                 portal_uri, strlen(portal_uri));
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "DHCP 门户地址下发失败: %s", esp_err_to_name(err));
    }

    portal_url_ = portal_uri;        // 302 跳转用同一个地址
    ESP_LOGI(TAG, "AP DHCP: DNS=%s，门户=%s", ip_str, portal_uri);
}

// ============================================================
// 连接控制
// ============================================================
/// @brief 连接到指定 WiFi。
/// @param ssid   目标 SSID（空或超长会被拒绝）
/// @param passwd 目标密码（最长 63 字节）
/// @param block  true：阻塞等待结果（最多 10 秒）；false：非阻塞
/// @return 阻塞模式：连接成功返回 true；非阻塞模式：发起成功返回 true
bool MyWifi::ConnectTo(const std::string& ssid, const std::string& passwd, bool block)
{
    if (ssid.empty()) {
        ESP_LOGE(TAG, "SSID cannot be empty");
        return false;
    }
    if (ssid.length() > 32) {
        ESP_LOGE(TAG, "SSID too long");
        return false;
    }
    if (passwd.length() > 63) {
        ESP_LOGE(TAG, "Password too long");
        return false;
    }

    is_connecting_ = true;
    esp_wifi_scan_stop();
    xEventGroupClearBits(event_group_, WIFI_CONNECTED_BIT | WIFI_FAIL_BIT);

    wifi_config_t wifi_config;
    bzero(&wifi_config, sizeof(wifi_config));
    strcpy((char*)wifi_config.sta.ssid, ssid.c_str());
    strcpy((char*)wifi_config.sta.password, passwd.c_str());
    wifi_config.sta.scan_method       = WIFI_ALL_CHANNEL_SCAN;
    wifi_config.sta.failure_retry_cnt = 1;
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));

    auto error = esp_wifi_connect();
    if (error != ESP_OK) {
        ESP_LOGE(TAG, "Failed to connect to WiFi: %d", error);
        is_connecting_ = false;
        return false;
    }
    ESP_LOGI(TAG, "Connecting to WiFi %s", ssid.c_str());

    if (block) {
        auto bits = xEventGroupWaitBits(event_group_,
                                        WIFI_CONNECTED_BIT | WIFI_FAIL_BIT,
                                        pdTRUE,
                                        pdFALSE,
                                        pdMS_TO_TICKS(10000));
        is_connecting_ = false;
        if (bits & WIFI_FAIL_BIT) {
            ESP_LOGE(TAG, "Failed to connect to WiFi %s", ssid.c_str());
            return false;
        }
        ESP_LOGI(TAG, "Connected to WiFi %s", ssid.c_str());
    }

    return true;
}

// ============================================================
// AP SSID
// ============================================================

/// @brief 根据前缀 + MAC 后两字节生成 AP SSID
/// @param prefix SSID 前缀
void MyWifi::SetApSsid(const std::string&& prefix)
{
    uint8_t mac[6];

    auto ret = esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP);
    if (ret != ESP_OK) {
        ESP_LOGW(TAG, "Failed to read MAC address, err=%s", esp_err_to_name(ret));
        mac[4] = esp_random() & 0xff;
        mac[5] = esp_random() & 0xff;
    }
    char ssid[32];
    snprintf(ssid, sizeof(ssid), "%s-%02X%02X", prefix.c_str(), mac[4], mac[5]);
    ap_ssid_ = ssid;
}