/**
 * @file    my_wifi.cc
 * @brief   WiFi 管理组件实现：STA 自动连接、扫描、AP 配置模式与内嵌 Web 配置页。
 *
 * 主要职责：
 *   - STA 模式：按 NVS 中保存的 SSID/密码自动扫描并连接，失败时按策略重连；
 *   - AP 配置模式：启动 SoftAP + Web 服务器，供用户填写 WiFi 凭据；
 *   - 与 MyStorage / MyNVS 协作持久化连接信息和高级配置。
 */

#include "my_wifi.h"
#include "esp_event.h"
#include "esp_wifi_default.h"
#include "esp_log.h"
#include <algorithm>
#include "esp_mac.h"
#include "lwip/ip4_addr.h"
#include "cJSON.h"

#define TAG "MyWifi"

/* ---- 事件组位定义 ---- */
#define WIFI_CONNECTED_BIT      BIT0    ///< 已获取 IP，连接成功
#define WIFI_FAIL_BIT           BIT1    ///< 配置模式下连接失败
#define SSID_VECTOR_FREE_BIT    BIT2    ///< scan_result_ 向量空闲，可写入/读取

/* ---- 内嵌前端资源（CMake EMBED_TXTFILES 生成） ---- */
extern const char index_html_start[] asm("_binary_index_html_gz_start");
extern const char index_html_end[]   asm("_binary_index_html_gz_end");
extern const char done_html_start[]  asm("_binary_done_html_gz_start");
extern const char done_html_end[]    asm("_binary_done_html_gz_end");

/// @brief 计算内嵌 .gz 二进制的真实字节数
/// @param start 资源起始地址
/// @param end   资源结束地址（EMBED_TXTFILES 末尾会多一个 '\0'）
/// @return 去掉末尾 '\0' 后的真实长度
/// @note 绝不能用 strlen()：gzip 头部第 11 字节起为文件名，其后紧跟 0x00，
///       strlen 会在那里截断（5746 字节的页面只剩 33 字节）。
static inline size_t EmbeddedBinSize(const char* start, const char* end)
{
    return static_cast<size_t>(end - start) - 1;
}

/* ---- 内嵌 TLS 证书（HTTPS 模式使用） ---- */
extern const char key_pem_start[]  asm("_binary_key_pem_start");
extern const char cert_pem_start[] asm("_binary_cert_pem_start");

// ============================================================
// 构造 / 析构
// ============================================================

/// @brief 构造 MyWifi：初始化事件组，加载 NVS 中的高级配置。
MyWifi::MyWifi()
    : storage_(MyStorage<WifiAuth>("Wifi", DECLARE_META(WifiAuth,
        FIELD(WifiAuth, ssid),
        FIELD(WifiAuth, passwd)
        )))
{
    event_group_ = xEventGroupCreate();
    xEventGroupSetBits(event_group_, SSID_VECTOR_FREE_BIT);

    MyNVS nvs("wifi", NVS_READONLY);
    if (ESP_OK != nvs.read("max_tx_power", max_tx_power_)) {
        max_tx_power_ = 0;
    }
    if (ESP_OK != nvs.read("remember_bssid", remember_bssid_)) {
        remember_bssid_ = 0;
    }
    if (ESP_OK != nvs.read("default_ssid", default_ssid_)) {
        default_ssid_.clear();
    }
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
/// @param ssid   网络名称（最长 32 字节）
/// @param passwd 网络密码（最长 63 字节）
/// @return 保存成功返回 true
bool MyWifi::SaveAuth(const std::string& ssid, const std::string& passwd)
{
    WifiAuth wifi;
    strcpy(wifi.ssid, ssid.c_str());
    strcpy(wifi.passwd, passwd.c_str());
    return storage_.Upsert([&wifi](const WifiAuth& auth) {
        return strcmp(auth.ssid, wifi.ssid) == 0;
    }, wifi);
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
        xEventGroupSetBits(this_->event_group_, WIFI_CONNECTED_BIT);
        break;

      case WIFI_EVENT_STA_DISCONNECTED:
        this_->HandleDisconnected();
        break;

      #if CONFIG_PRINT_DEBUG_INFO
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

    xEventGroupWaitBits(event_group_, SSID_VECTOR_FREE_BIT, pdTRUE, pdFALSE, portMAX_DELAY);
    scan_result_.resize(ap_num);
    auto* data_ptr = scan_result_.data();
    esp_wifi_scan_get_ap_records(&ap_num, scan_result_.data());

    // 排序规则：默认 SSID 优先，其次按 RSSI 从强到弱
    std::sort(data_ptr, data_ptr + ap_num, [this](const wifi_ap_record_t& a, const wifi_ap_record_t& b) {
        if (default_ssid_ == (char*)a.ssid) {
            return true;
        }
        if (default_ssid_ == (char*)b.ssid) {
            return false;
        }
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
                            it->bssid[0], it->bssid[1], it->bssid[2],
                            it->bssid[3], it->bssid[4], it->bssid[5],
                            it->rssi, it->primary, it->authmode);
                    WifiRecord record = {};
                    record.authmode = it->authmode;
                    record.channel  = it->primary;
                    strcpy(reinterpret_cast<char*>(record.ssid), auth.ssid);
                    strcpy(reinterpret_cast<char*>(record.passwd), auth.passwd);
                    memcpy(record.bssid, it->bssid, 6);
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

/// @brief 进入配置模式：启动 SoftAP 与 Web 服务器，并在主循环中常驻。
void MyWifi::EnterConfigMode()
{
    if (!timer_scan_) {
        ESP_LOGE(TAG, "WiFi stopped, cannot enter config mode");
        return;
    }
    ESP_LOGI(TAG, "Entering config mode");
    config_mode_ = true;

    StartAccessPoint();
    StartWebServer();

    ESP_LOGI(TAG, "Config mode started");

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

        esp_netif_ip_info_t ip_info;
        IP4_ADDR(&ip_info.ip,      192, 168, 4, 1);
        IP4_ADDR(&ip_info.gw,      192, 168, 4, 1);
        IP4_ADDR(&ip_info.netmask, 255, 255, 255, 0);
        esp_netif_dhcps_stop(ap_if_);
        esp_netif_set_ip_info(ap_if_, &ip_info);
        esp_netif_dhcps_start(ap_if_);
    }

    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_LOGI(TAG, "AP started, SSID: %s", ap_ssid_.c_str());

    // 加载 NVS 中的高级配置
    MyNVS nvs("wifi", NVS_READWRITE);

    std::string ota_url;
    if (ESP_OK == nvs.read("ota_url", ota_url)) {
        ota_url_ = ota_url;
    }

    if (ESP_OK == nvs.read("max_tx_power", max_tx_power_)) {
        ESP_LOGI(TAG, "WiFi max tx power from NVS: %d", max_tx_power_);
        ESP_ERROR_CHECK(esp_wifi_set_max_tx_power(max_tx_power_));
    } else {
        esp_wifi_get_max_tx_power(&max_tx_power_);
    }

    // 注意：以下两项读取成功后赋值与默认值相反，属于既有逻辑，此处仅规范化注释。
    if (ESP_OK == nvs.read("remember_bssid", remember_bssid_)) {
        remember_bssid_ = false;        // 默认值
    }
    if (ESP_OK == nvs.read("sleep_mode", sleep_mode_)) {
        sleep_mode_ = true;             // 默认值
    }

    // 重启扫描
    if (timer_scan_ != nullptr) {
        esp_timer_stop(timer_scan_);
    }
    esp_wifi_scan_start(nullptr, false);
    ESP_LOGI(TAG, "AP mode ready, scanning started");
}

// ============================================================
// HTTP 处理
// ============================================================

/// @brief 主页处理：返回 gzip 压缩的配置页面。
void MyWifi::IndexHandle(AsyncWebServerRequest* req)
{
    req->send_P(
        200,
        "text/html; charset=utf-8",
        index_html_start,
        EmbeddedBinSize(index_html_start, index_html_end),
        "gzip"
    );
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
// Web 服务器
// ============================================================

/// @brief 启动配置 Web 服务器（HTTPS 可选），注册所有路由。
void MyWifi::StartWebServer()
{
    #ifdef CONFIG_ENABLE_HTTPS
        server_ = new AsyncWebServer(443);
        if (!server_->enableTls(cert_pem_start, key_pem_start)) {
            ESP_LOGE(TAG, "HTTPS start failed");
            return;
        }
    #else
        server_ = new AsyncWebServer(80);
    #endif

    server_->on("/", IndexHandle);
    server_->on("/index.html", IndexHandle);

    server_->on("/done.html", [this](AsyncWebServerRequest* req) {
        req->send_P(
            200,
            "text/html; charset=utf-8",
            done_html_start,
            EmbeddedBinSize(done_html_start, done_html_end),
            "gzip"
        );
    });

    /// 已保存 SSID 列表（默认 SSID 排在最前）
    server_->on("/saved/list", [this](AsyncWebServerRequest* req) {
        std::string json;
        json.reserve(512);
        json += R"([)";
        if (!default_ssid_.empty()) {
            json += R"(")";
            json += default_ssid_;
            json += R"(",)";
        }
        storage_.ForeachReadOnly([this, &json](const WifiAuth& wifi) {
            if (default_ssid_ != wifi.ssid) {
                json += R"(")";
                json += std::string(wifi.ssid);
                json += R"(",)";
            }
            return false;
        });
        if (json.back() == ',') {
            json.pop_back();
        }
        json += R"(])";
        req->send(200, "application/json", json);
    });

    /// 设置默认 SSID
    server_->on("/saved/set_default", [this](AsyncWebServerRequest* req) {
        default_ssid_ = req->arg("ssid");
        MyNVS nvs("wifi", NVS_READWRITE);
        auto err = nvs.write("default_ssid", default_ssid_);
        if (err == ESP_OK) {
            req->send(200, "application/json", R"({"success":true})");
        } else {
            req->send(500, "application/json", R"({"success":false})");
        }
    });

    /// 删除指定 SSID
    server_->on("/saved/delete", [this](AsyncWebServerRequest* req) {
        std::string ssid = req->arg("ssid");
        if (ssid == default_ssid_) {
            default_ssid_.clear();
        }
        bool del = storage_.Del([&ssid](const WifiAuth& wifi) {
            return strcmp(wifi.ssid, ssid.c_str()) == 0;
        });
        if (del) {
            req->send(200, "application/json", R"({"success":true})");
        } else {
            req->send(200, "application/json", R"({"success":false, "error":"SSID not found"})");
        }
    });

    /// 扫描结果（临时交换 scan_result_，避免与扫描事件竞争）
    server_->on("/scan", [this](AsyncWebServerRequest* req) {
        std::string json;
        json.reserve(2048);

        json += R"([)";
        xEventGroupWaitBits(event_group_, SSID_VECTOR_FREE_BIT, pdTRUE, pdFALSE, portMAX_DELAY);
        auto result = std::move(scan_result_);
        xEventGroupSetBits(event_group_, SSID_VECTOR_FREE_BIT);

        auto scan_size = result.size();
        for (size_t i = 0; i < scan_size; i++) {
            json += R"({"ssid":")";
            json += (char*)result[i].ssid;
            json += R"(","rssi":)";
            json += std::to_string(result[i].rssi);
            json += R"(,"authmode":)";
            json += std::to_string(result[i].authmode);
            json += R"(},)";
        }
        if (json.back() == ',') {
            json.pop_back();
        }
        json += R"(])";
        req->send(200, "application/json", json.c_str());
    });

    /// 提交 WiFi 连接请求
    server_->on("/submit", HTTP_POST,
        [](AsyncWebServerRequest* req) {},
        nullptr,
        [this](AsyncWebServerRequest* req, uint8_t* data, size_t len, size_t index, size_t total) {
            if (total > 1024) {
                req->send(400, "text/plain", "Payload too large");
                return;
            }

            // 小数据块直接就地解析，大数据块缓存到 json_
            const char* json_ptr = nullptr;
            if (len == total) {
                json_ptr = (const char*)data;
            } else {
                if (index == 0) {
                    json_.clear();
                }
                json_.append((char*)data, len);
                if (index + len == total) {
                    json_ptr = json_.c_str();
                }
            }

            if (!json_ptr) {
                return;
            }

            auto* json = cJSON_Parse(json_ptr);
            if (!json) {
                req->send(400, "Invalid JSON.");
                return;
            }

            auto* ssid   = cJSON_GetObjectItemCaseSensitive(json, "ssid");
            auto* passwd = cJSON_GetObjectItemCaseSensitive(json, "password");
            if (!cJSON_IsString(ssid) || (ssid->valuestring == NULL) || (strlen(ssid->valuestring) >= 33)) {
                req->send(200, "application/json", R"({"success":false,"error":"无效的 SSID"})");
                cJSON_Delete(json);
                return;
            }

            std::string ssid_str   = ssid->valuestring;
            std::string passwd_str;
            if (cJSON_IsString(passwd) && (passwd->valuestring != NULL) && (strlen(passwd->valuestring) < 65)) {
                passwd_str = passwd->valuestring;
            }

            if (ConnectTo(ssid_str, passwd_str)) {
                SaveAuth(ssid_str, passwd_str);
                req->send(200, "application/json", R"({"success":true})");
            } else {
                req->send(200, "application/json", R"({"success":false,"error":"无法连接到 WiFi"})");
            }
            cJSON_Delete(json);
        }
    );

    /// 重启设备（异步延迟 500ms）
    server_->on("/reboot", [this](AsyncWebServerRequest* req) {
        req->send(200, "application/json", R"({"success":true})");
        ESP_LOGI(TAG, "Rebooting...");
        xTaskCreate([](void* ctx) {
            vTaskDelay(pdMS_TO_TICKS(500));
            esp_restart();
        }, "reboot_task", 4096, nullptr, 5, NULL);
    });

    /// 读取高级配置
    server_->on("/advanced/config", [this](AsyncWebServerRequest* req) {
        std::string json;
        json.reserve(512);
        json += R"({"ota_url":")";
        json += ota_url_;
        json += R"(","max_tx_power":)";
        json += std::to_string(max_tx_power_);
        json += R"(,"remember_bssid":)";
        json += std::to_string(remember_bssid_);
        json += R"(,"sleep_mode":)";
        json += std::to_string(sleep_mode_);
        json += R"(})";
        req->send(200, "application/json", json);
    });

    /// 提交高级配置
    server_->on("/advanced/submit", HTTP_POST,
        [](AsyncWebServerRequest* req) {},
        nullptr,
        [this](AsyncWebServerRequest* req, uint8_t* data, size_t len, size_t index, size_t total) {
            if (total > 1024) {
                req->send(400, "text/plain", "Payload too large");
                return;
            }

            const char* json_ptr = nullptr;
            if (len == total) {
                json_ptr = (const char*)data;
            } else {
                if (index == 0) {
                    json_.clear();
                }
                json_.append((char*)data, len);
                if (index + len == total) {
                    json_ptr = json_.c_str();
                }
            }
            #if CONFIG_PRINT_DEBUG_INFO
                ESP_LOGW(TAG, "Receive: %s", json_ptr);
            #endif

            if (!json_ptr) {
                return;
            }

            auto* json = cJSON_Parse(json_ptr);
            if (!json) {
                req->send(400, "Invalid JSON.");
                return;
            }

            MyNVS nvs("wifi", NVS_READWRITE);
            esp_err_t err = ESP_OK;

            auto* ota_url = cJSON_GetObjectItem(json, "ota_url");
            if (cJSON_IsString(ota_url) && ota_url->valuestring) {
                ota_url_ = ota_url->valuestring;
                err = nvs.write("ota_url", ota_url_);
                if (err != ESP_OK) {
                    ESP_LOGE(TAG, "Failed to save OTA URL: %d", err);
                }
            }

            auto* max_tx_power = cJSON_GetObjectItem(json, "max_tx_power");
            if (cJSON_IsNumber(max_tx_power)) {
                max_tx_power_ = max_tx_power->valueint;
                err = esp_wifi_set_max_tx_power(max_tx_power_);
                if (err != ESP_OK) {
                    ESP_LOGE(TAG, "Failed to set WiFi power: %d", err);
                    req->send(500, "text/plain", "Failed to set WiFi power");
                }
                err = nvs.write("max_tx_power", max_tx_power_);
                if (err != ESP_OK) {
                    ESP_LOGE(TAG, "Failed to save WiFi power: %d", err);
                }
            }

            auto* remember_bssid = cJSON_GetObjectItem(json, "remember_bssid");
            if (cJSON_IsBool(remember_bssid)) {
                remember_bssid_ = cJSON_IsTrue(remember_bssid);
                err = nvs.write("remember_bssid", remember_bssid_);
                if (err != ESP_OK) {
                    ESP_LOGE(TAG, "Failed to save remember_bssid: %d", err);
                }
            }

            auto* sleep_mode = cJSON_GetObjectItem(json, "sleep_mode");
            if (cJSON_IsBool(sleep_mode)) {
                sleep_mode_ = cJSON_IsTrue(sleep_mode);
                err = nvs.write("sleep_mode", sleep_mode_);
                if (err != ESP_OK) {
                    ESP_LOGE(TAG, "Failed to save sleep_mode: %d", err);
                }
            }

            req->send(200, "application/json", R"({"success":true})");
            cJSON_Delete(json);
        }
    );

    /// 未匹配路由统一返回 404 页面
    server_->onNotFound([](AsyncWebServerRequest* req) {
        req->send_P(
            404,
            "text/html; charset=utf-8",
            page404_gz,
            page404_gz_len(),
            "gzip"
        );
    });

    server_->begin();
}

// ============================================================
// AP SSID
// ============================================================

/// @brief 根据前缀 + MAC 后两字节生成 AP SSID（如 wifi-A1B2）。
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