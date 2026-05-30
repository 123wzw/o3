#include "yara_engine.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <filesystem>

namespace fs = std::filesystem;

YaraEngine::YaraEngine() {
}

YaraEngine::~YaraEngine() {
    cleanup();
}

bool YaraEngine::init() {
    int result = yr_initialize();
    if (result != ERROR_SUCCESS) {
        std::cerr << "Failed to initialize YARA: " << result << std::endl;
        return false;
    }

    result = yr_compiler_create(&compiler_);
    if (result != ERROR_SUCCESS) {
        std::cerr << "Failed to create YARA compiler: " << result << std::endl;
        yr_finalize();
        return false;
    }

    initialized_ = true;
    return true;
}

void YaraEngine::cleanup() {
    if (rules_) {
        yr_rules_destroy(rules_);
        rules_ = nullptr;
    }
    if (compiler_) {
        yr_compiler_destroy(compiler_);
        compiler_ = nullptr;
    }
    if (initialized_) {
        yr_finalize();
        initialized_ = false;
    }
}

bool YaraEngine::load_rules(const std::string& rules_path) {
    if (!initialized_) {
        std::cerr << "YARA not initialized" << std::endl;
        return false;
    }

    if (rules_) {
        yr_rules_destroy(rules_);
        rules_ = nullptr;
    }

    std::vector<std::string> rule_files;

    if (fs::is_directory(rules_path)) {
        for (const auto& entry : fs::directory_iterator(rules_path)) {
            if (entry.path().extension() == ".yar" || entry.path().extension() == ".yara") {
                rule_files.push_back(entry.path().string());
            }
        }
    } else {
        rule_files.push_back(rules_path);
    }

    for (const auto& file : rule_files) {
        FILE* fh = fopen(file.c_str(), "r");
        if (!fh) {
            std::cerr << "Cannot open rule file: " << file << std::endl;
            continue;
        }

        int errors = yr_compiler_add_file(compiler_, fh, nullptr, file.c_str());
        fclose(fh);

        if (errors > 0) {
            std::cerr << "Errors compiling " << file << ": " << errors << " errors" << std::endl;
            return false;
        }
    }

    int result = yr_compiler_get_rules(compiler_, &rules_);
    if (result != ERROR_SUCCESS) {
        std::cerr << "Failed to get compiled rules: " << result << std::endl;
        return false;
    }

    return true;
}

int YaraEngine::scan_callback(YR_SCAN_CONTEXT* context, int message, void* message_data, void* user_data) {
    auto matches = static_cast<std::vector<YaraMatch>*>(user_data);

    if (message == CALLBACK_MSG_RULE_MATCHING) {
        YR_RULE* rule = static_cast<YR_RULE*>(message_data);
        
        YaraMatch match;
        match.rule_name = rule->identifier;
        
        if (rule->ns && rule->ns->name) {
            match.namespace_name = rule->ns->name;
        }

        YR_META* meta;
        yr_rule_metas_foreach(rule, meta) {
            if (meta->type == META_TYPE_STRING) {
                match.tags.push_back(std::string(meta->string) + "=" + meta->string);
            }
        }

        matches->push_back(match);
    }

    return CALLBACK_CONTINUE;
}

bool YaraEngine::scan_string(const std::string& data, std::vector<YaraMatch>& matches) {
    if (!rules_) {
        return false;
    }

    matches.clear();

    int result = yr_rules_scan_mem(
        rules_,
        data.c_str(),
        data.size(),
        SCAN_FLAGS_FAST_MODE,
        scan_callback,
        &matches,
        nullptr
    );

    return result == ERROR_SUCCESS;
}
