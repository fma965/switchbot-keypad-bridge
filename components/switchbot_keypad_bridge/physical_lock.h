#pragma once

#include "nimble_compat.h"

#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace esphome {
namespace switchbot_keypad_bridge {

enum class PhysicalLockModel : uint8_t {
  UNKNOWN = 0,
  LOCK,
  LOCK_LITE,
  LOCK_PRO,
  LOCK_ULTRA,
  LOCK_VISION,
  LOCK_VISION_PRO,
  LOCK_PRO_WIFI,
  LOCK_ULTRA_MAX,
};

const char *physical_lock_model_str(PhysicalLockModel model);
PhysicalLockModel physical_lock_model_from_api_type(const std::string &device_type);
bool is_supported_physical_lock_type(const std::string &device_type);

// Notification mailbox of one lock connection (defined in physical_lock.cpp).
struct LockNotifyWaiter;

class PhysicalLockClient {
 public:
  struct Config {
    std::string mac;
    PhysicalLockModel model{PhysicalLockModel::UNKNOWN};
    uint8_t key_id{0};
    std::array<uint8_t, 16> key{};
    // Ask the lock for a short BLE connection interval (see ble_utils.h).
    // Only the keypad-to-lock relay sets this; linking and provisioning keep
    // NimBLE's defaults.
    bool fast_connection{false};
  };

  // Coarse progress of one encrypted exchange, reported through the optional
  // callback below. Callers map these phases to their own user-facing steps.
  enum class Phase : uint8_t {
    SCAN = 0,
    CONNECT,
    DISCOVER,
    SESSION,
    COMMAND,
  };
  using ProgressCallback = std::function<void(Phase)>;
  using CommandProgressCallback = std::function<void(size_t command_index)>;
  using ResponseCallback = std::function<void(const std::vector<uint8_t> &response)>;

  PhysicalLockClient();
  ~PhysicalLockClient();
  PhysicalLockClient(const PhysicalLockClient &) = delete;
  PhysicalLockClient &operator=(const PhysicalLockClient &) = delete;

  // Pre-warm: connect to the lock, subscribe and open one encrypted session
  // now, then hold it for up to `hold_ms`. The next send_plaintext() /
  // send_plaintext_sequence() with the same lock and key slot takes over the
  // held session instead of paying for connect + discovery + session setup.
  // The session is single-use: it is torn down after that one exchange, or
  // when `hold_ms` runs out unused. Blocks for up to hold_ms, so call it from
  // a task, never from loop(). Returns true when a session was opened (used
  // or not), false when it could not be opened.
  bool prewarm(const Config &config, uint32_t hold_ms, std::string &error_out);

  // Verify that the configured key/slot can open an encrypted BLE session and
  // return a plausible lock-info payload.
  bool verify(const Config &config, std::string &error_out,
              const ProgressCallback &progress = nullptr);

  // Send one SwitchBot plaintext command body (the bytes after the leading
  // 0x57 command marker) to the physical lock and return the decrypted notify
  // payload from the lock. The caller provides the key/slot for this session.
  bool send_plaintext(const Config &config, const uint8_t *plaintext,
                      size_t plaintext_len, std::vector<uint8_t> &response_plaintext,
                      std::string &error_out,
                      const ProgressCallback &progress = nullptr,
                      const ResponseCallback &response_callback = nullptr);

  // Send a short provisioning sequence over one encrypted session. This
  // mirrors the official keypad/lock binding flow where several 0F 20 ...
  // writes share the same IV.
  bool send_plaintext_sequence(const Config &config,
                               const std::vector<std::vector<uint8_t>> &commands,
                               std::vector<std::vector<uint8_t>> &responses,
                               std::string &error_out,
                               const ProgressCallback &progress = nullptr,
                               const ResponseCallback &response_callback = nullptr);

  // Provision the keypad/lock shared key with the lock's cloud credential,
  // then verify the freshly-written shared slot on the same BLE connection.
  bool provision_and_verify_shared_key(
      const Config &provisioning_config,
      const std::vector<std::vector<uint8_t>> &provision_commands,
      std::vector<std::vector<uint8_t>> &provision_responses,
      const Config &shared_config,
      std::string &error_out,
      const ProgressCallback &provision_progress = nullptr,
      const CommandProgressCallback &provision_command_progress = nullptr,
      const ProgressCallback &verify_progress = nullptr);

 private:
  enum class CryptoMode : uint8_t { CTR, GCM };

  struct Session {
    CryptoMode mode{CryptoMode::CTR};
    std::array<uint8_t, 16> ctr_iv{};
    std::array<uint8_t, 12> gcm_iv{};
  };

  struct HeldSession;

  // Runs `commands` over an already open session (shared by the normal and
  // the pre-warmed path). Returns false on any failure; `responses` holds the
  // replies received so far.
  bool run_commands_(const Config &config, Session &session,
                     NimBLERemoteCharacteristic *rx, LockNotifyWaiter &waiter,
                     const std::vector<std::vector<uint8_t>> &commands,
                     std::vector<std::vector<uint8_t>> &responses,
                     std::string &error_out, const ProgressCallback &progress,
                     const ResponseCallback &response_callback);
  // Caller holds mutex_. Returns the held session if it matches `config`,
  // is still connected and is not older than its hold time; otherwise tears
  // it down and returns nullptr.
  std::unique_ptr<HeldSession> take_held_(const Config &config);
  void teardown_(HeldSession &held);

  bool connect_(const Config &config, NimBLEClient *&client,
                NimBLERemoteCharacteristic *&rx,
                NimBLERemoteCharacteristic *&tx,
                std::string &error_out,
                const ProgressCallback &progress);
  bool parse_session_response_(const std::string &wire, Session &session,
                               std::string &error_out);
  bool send_encrypted_(const Config &config, const Session &session,
                       NimBLERemoteCharacteristic *rx, const uint8_t *plaintext,
                       size_t plaintext_len, std::string &error_out);
  bool decrypt_notify_(const Config &config, const Session &session,
                       const std::string &wire, std::vector<uint8_t> &out,
                       std::string &error_out);

  // Last advertisement address seen for cached_mac_, including its BLE
  // address type. Lets follow-up connects skip the ~2.5 s discovery scan —
  // the dominant cost of a relay round-trip. Invalidated when a connect
  // through it fails (the next attempt re-scans).
  NimBLEAddress cached_addr_{};
  std::string   cached_mac_;

  // Serialises every exchange with the lock, so a relay that arrives while a
  // pre-warm is still connecting waits for it instead of racing it.
  std::recursive_mutex mutex_;
  std::unique_ptr<HeldSession> held_;
  uint32_t held_token_{0};
  SemaphoreHandle_t claim_sem_{nullptr};
};

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
