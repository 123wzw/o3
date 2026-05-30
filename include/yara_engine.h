#ifndef YARA_ENGINE_H
#define YARA_ENGINE_H

#include <string>
#include <vector>
#include <yara.h>

struct YaraMatch {
    std::string rule_name;
    std::string namespace_name;
    std::vector<std::string> tags;
};

class YaraEngine {
public:
    YaraEngine();
    ~YaraEngine();

    bool init();
    bool load_rules(const std::string& rules_path);
    bool scan_string(const std::string& data, std::vector<YaraMatch>& matches);
    void cleanup();

private:
    static int scan_callback(YR_SCAN_CONTEXT* context, int message, void* message_data, void* user_data);

    YR_COMPILER* compiler_ = nullptr;
    YR_RULES* rules_ = nullptr;
    bool initialized_ = false;
};

#endif
