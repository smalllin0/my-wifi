/**
 * @file    server.cc
 * @brief   MyWifi 的 Web 服务器实现：配置页面、扫描列表、凭据管理、高级配置。
 *
 * 拆分原则：
 *   - 本文件只承载 HTTP 层（路由注册、请求解析、JSON 组装）；
 *   - WiFi 状态机（扫描 / 连接 / 重连）在 my_wifi.cc；
 *   - StartWebServer / IndexHandle 仍是 MyWifi 的成员函数，仅定义搬到这里，
 *     因为路由 lambda 直接访问 MyWifi 私有成员（default_ssid_ / storage_ /
 *     scan_result_ / json_ 等），拆成独立类需暴露十几处接口，收益不大。
 */

#include "my_wifi.h"
#include "aw/HttpServer.h"
#include "esp_log.h"
#include "cJSON.h"
#include <utility>
#include "my_background.h"

#define TAG "MyWifi"

// 事件组位定义
#define SSID_VECTOR_FREE_BIT    BIT2    // scan_result_ 向量空闲，可写入/读取

// 内嵌前端资源（CMake EMBED_TXTFILES 生成） ----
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

/// @brief 把分片的 POST body 收齐进 buf，返回 NUL 结尾的首地址
/// @param buf    跨分片累积用的缓冲（调用方持有，通常是 MyWifi::json_）
/// @param data   本片数据
/// @param len    本片长度
/// @param index  本片在 body 中的偏移
/// @param total  body 总长度
/// @return body 收齐时返回 buf.c_str()，否则返回 nullptr
/// @note 绝对不能把 pbuf 里的 payload 直接当 C 串用：它没有 NUL 结尾，
///       `%s` 会一路读进缓冲区之后的堆内存，`cJSON_Parse` 在报文不完整时
///       也会越界读。单次到达（len == total）同样要拷一次 —— 上限定在
///       1KB，这点拷贝远比"偶尔打印出一堆乱码/读到别人的堆"划算。
static const char* CollectBody(std::string& buf, const uint8_t* data, size_t len, uint64_t index, uint64_t total)
{
    if (index == 0) buf.clear();
    buf.append(reinterpret_cast<const char*>(data), len);
    if (index + len < total) return nullptr;
    return buf.c_str();
}


// ============================================================
// 静态页面
// ============================================================

/// @brief 主页处理：返回 gzip 压缩的配置页面。
void MyWifi::IndexHandle(aw::HttpRequest& req)
{
    req.SendStatic(
        200,
        "text/html; charset=utf-8",
        index_html_start,
        EmbeddedBinSize(index_html_start, index_html_end),
        "gzip"
    );
}

// ============================================================
// Web 服务器装配
// ============================================================

/// @brief 启动配置 Web 服务器
/// 一定要有一个 80 明文监听：iOS / Android / Windows 的 Captive Portal 探测
/// 全是 `http://<域名或IP>/...` 的明文 GET，而且系统的 CNA（登录页浏览器）
/// 不信任自签证书 —— 只起 443 时这些探测直接连不上，系统判定"已连接但无网络"，
/// 于是**只显示无 Internet，不弹登录页**。
/// `CONFIG_ENABLE_HTTPS` 只是在 80 之外再加一个 443，不是替代 80。
void MyWifi::StartWebServer()
{
    if (http_server_ == nullptr) {
        http_server_ = new aw::HttpServer(80);
        RegisterRoutes(http_server_, true);       // portal：未知路径 302 回首页
        http_server_->Begin();
        ESP_LOGI(TAG, "HTTP 配置页已启动：80 端口（门户地址 %s）",
                 portal_url_.empty() ? "未进入配网" : portal_url_.c_str());
    }

    #ifdef CONFIG_ENABLE_HTTPS
        if (server_ == nullptr) {
            auto* srv = new aw::HttpServer(443);
            if (!srv->EnableTls()) {                    // 无参 = 用组件内置的双端点证书
                ESP_LOGE(TAG, "HTTPS start failed");
                delete srv;                             // 80 仍在，配网不受影响
            } else {
                server_ = srv;
                RegisterRoutes(server_, false);         // 正常页面：未匹配交给框架内置 404
                server_->Begin();
            }
        }
    #endif
}

/// @brief 注册全部路由
/// @param portal true 时把 OnNotFound 换成 302 → 首页：
///        `/generate_204`、`/hotspot-detect.html`、`/connecttest.txt` 这些
///        系统探测路径都会落到这里，302 是三大系统都能识别的"有门户"信号
///        （返回 204 反而会被判定为"网络正常"，永远不跳转）。
void MyWifi::RegisterRoutes(aw::HttpServer* srv, bool portal)
{
    srv->On("/", IndexHandle);
    srv->On("/index", IndexHandle);
    srv->On("/index.htm*", [](aw::HttpRequest& req) { req.Redirect("/"); });

    srv->On("/done.html", [this](aw::HttpRequest& req) {
        req.SendStatic(
            200,
            "text/html; charset=utf-8",
            done_html_start,
            EmbeddedBinSize(done_html_start, done_html_end),
            "gzip"
        );
    });

    /// 已保存 SSID 列表（默认 SSID 排在最前）
    srv->On("/saved/list", [this](aw::HttpRequest& req) {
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
        req.Send(200, "application/json", json);
    });

    /// 设置默认 SSID
    srv->On("/saved/set_default", [this](aw::HttpRequest& req) {
        default_ssid_ = req.arg("ssid");
        MyNVS nvs("wifi", NVS_READWRITE);
        auto err = nvs.write("default_ssid", default_ssid_);
        if (err == ESP_OK) {
            req.Send(200, "application/json", R"({"success":true})");
        } else {
            req.Send(500, "application/json", R"({"success":false})");
        }
    });

    /// 删除指定 SSID
    srv->On("/saved/delete", [this](aw::HttpRequest& req) {
        std::string ssid = req.arg("ssid");
        if (ssid == default_ssid_) {
            default_ssid_.clear();
        }
        bool del = storage_.Del([&ssid](const WifiAuth& wifi) {
            return strcmp(wifi.ssid, ssid.c_str()) == 0;
        });
        if (del) {
            req.Send(200, "application/json", R"({"success":true})");
        } else {
            req.Send(200, "application/json", R"({"success":false, "error":"SSID not found"})");
        }
    });

    /// 扫描结果（非阻塞：位被占说明扫描侧正在写，直接回 []）
    srv->On("/scan", [this](aw::HttpRequest& req) {
        if (!(xEventGroupGetBits(event_group_) & SSID_VECTOR_FREE_BIT)) {
            req.Send(200, "application/json", "[]");
            return;
        }

        std::string json;
        json += R"([)";
        auto& result = scan_result_;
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
        req.Send(200, "application/json", json);
    });

    /// 提交 WiFi 连接请求
    /// @note 主 handler 传的是空 lambda 而不是 nullptr：aw 的 CanHandle() 会把
    ///       "没有 on_request_" 的处理器当成不匹配（IsTrivial），传 nullptr
    ///       反而整个路由都不生效；空 lambda 让路由匹配、又不抢响应。
    srv->On("/submit", aw::kMaskPost,
        [](aw::HttpRequest&) {},
        nullptr,
        [this](aw::HttpRequest& req, const uint8_t* data, size_t len, uint64_t index, uint64_t total) {
            // 超大 body 的每个分片都会进到这里；只让首个分片回一次 400。
            // HttpRequest::Send 已经有"已有响应"的护栏（response_ 非空就直接
            // 丢弃新响应），这里再判一次是为了不白构造 response 对象。
            if (total > 1024) {
                if (index == 0) {
                    req.Send(400, "text/plain", "Payload too large");
                }
                return;
            }

            // 收齐 body 再解析：pbuf 里的 payload 不是 C 串，必须拷一次
            const char* json_ptr = CollectBody(json_, data, len, index, total);
            if (!json_ptr) {
                return;
            }

            auto* json = cJSON_Parse(json_ptr);
            if (!json) {
                req.Send(400, "text/plain", "Invalid JSON.");
                return;
            }

            auto* ssid   = cJSON_GetObjectItemCaseSensitive(json, "ssid");
            auto* passwd = cJSON_GetObjectItemCaseSensitive(json, "password");
            if (!cJSON_IsString(ssid) || (ssid->valuestring == NULL) || (strlen(ssid->valuestring) >= 33)) {
                req.Send(200, "application/json", R"({"success":false,"error":"无效的 SSID"})");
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
                req.Send(200, "application/json", R"({"success":true})");
            } else {
                req.Send(200, "application/json", R"({"success":false,"error":"无法连接到 WiFi"})");
            }
            cJSON_Delete(json);
        }
    );

    /// 重启设备
    srv->On("/reboot", [this](aw::HttpRequest& req) {
        req.Send(200, "application/json", R"({"success":true})");
        ESP_LOGI(TAG, "Rebooting...");
        MyBackground::GetInstance().Schedule(
            "Reboot",
            [](void* ctx) -> bool {
                esp_restart();
                return false;
            },
            nullptr
        );
    });

    /// 读取高级配置
    srv->On("/advanced/config", [this](aw::HttpRequest& req) {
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
        req.Send(200, "application/json", json);
    });

    /// 提交高级配置
    srv->On("/advanced/submit", aw::kMaskPost,
        [](aw::HttpRequest&) {},
        nullptr,
        [this](aw::HttpRequest& req, const uint8_t* data, size_t len, uint64_t index, uint64_t total) {
            // 超大 body 的每个分片都会进到这里；只让首个分片回一次 400。
            if (total > 1024) {
                if (index == 0) {
                    req.Send(400, "text/plain", "Payload too large");
                }
                return;
            }

            const char* json_ptr = CollectBody(json_, data, len, index, total);
            if (!json_ptr) return;

            #if CONFIG_PRINT_MYWIFI_DEBUG_INFO
                ESP_LOGW(TAG, "Receive: %s", json_ptr);
            #endif

            auto* json = cJSON_Parse(json_ptr);
            if (!json) {
                req.Send(400, "text/plain", "Invalid JSON.");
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
                    req.Send(500, "text/plain", "Failed to set WiFi power");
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

            req.Send(200, "application/json", R"({"success":true})");
            cJSON_Delete(json);
        }
    );

    if (portal) {
        //   iOS/macOS  http://captive.apple.com/hotspot-detect.html
        //   Android    http://connectivitycheck.gstatic.com/generate_204
        //   Windows    http://www.msftconnecttest.com/connecttest.txt。
        srv->OnNotFound([this](aw::HttpRequest& req) {
            req.Redirect(portal_url_.empty() ? std::string("/") : portal_url_);
        });
    }
}
