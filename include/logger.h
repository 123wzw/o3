#ifndef LOGGER_H
#define LOGGER_H

#include <string>
#include <fstream>
#include <mutex>
#include <memory>

enum class LogLevel {
    DEBUG,
    INFO,
    WARN,
    ERROR,
    ALERT
};

class Logger {
public:
    Logger(const std::string& log_file = "");
    ~Logger();

    void log(LogLevel level, const std::string& message);
    void debug(const std::string& message);
    void info(const std::string& message);
    void warn(const std::string& message);
    void error(const std::string& message);
    void alert(const std::string& message);

    void set_log_file(const std::string& log_file);
    void set_min_level(LogLevel level);

private:
    std::string level_to_string(LogLevel level);
    std::string get_timestamp();

    std::ofstream file_stream_;
    std::mutex mutex_;
    LogLevel min_level_ = LogLevel::INFO;
    bool use_stdout_ = true;
};

#endif
