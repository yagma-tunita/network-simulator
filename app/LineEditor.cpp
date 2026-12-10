#include "LineEditor.hpp"

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#else
#include <unistd.h>
#include <termios.h>
#include <sys/ioctl.h>
#endif

namespace
{
    std::vector<std::string> g_history;
    LineEditor::Completer g_completer;
    const std::size_t kMaxHistory = 500;
    std::size_t g_lastRows = 0;

    std::size_t TerminalColumns()
    {
#ifdef _WIN32
        CONSOLE_SCREEN_BUFFER_INFO info;
        if(GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info))
        {
            int width = int(info.srWindow.Right) - int(info.srWindow.Left) + 1;
            if(width > 0) return std::size_t(width);
        }
#else
        winsize ws{};
        if(ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0)
            return std::size_t(ws.ws_col);
#endif
        return 80;
    }

    bool IsWordChar(unsigned char c)
    {
        return std::isalnum(c) != 0 || c == '_' || c == '-' || c == '.' ||
               c == '/' || c == ':' || c == '@';
    }

    std::size_t WordLeft(const std::string &buf, std::size_t pos)
    {
        while(pos > 0 && !IsWordChar(static_cast<unsigned char>(buf[pos - 1])))
            --pos;
        while(pos > 0 && IsWordChar(static_cast<unsigned char>(buf[pos - 1])))
            --pos;
        return pos;
    }

    std::size_t WordRight(const std::string &buf, std::size_t pos)
    {
        while(pos < buf.size() &&
              !IsWordChar(static_cast<unsigned char>(buf[pos])))
            ++pos;
        while(pos < buf.size() &&
              IsWordChar(static_cast<unsigned char>(buf[pos])))
            ++pos;
        return pos;
    }

    void HistoryUp(std::string &buf, std::size_t &pos, int &histIdx,
                   std::string &draft)
    {
        if(histIdx <= 0)
            return;
        if(histIdx == int(g_history.size()))
            draft = buf;
        --histIdx;
        buf = g_history[std::size_t(histIdx)];
        pos = buf.size();
    }

    void HistoryDown(std::string &buf, std::size_t &pos, int &histIdx,
                     const std::string &draft)
    {
        if(histIdx + 1 < int(g_history.size()))
        {
            ++histIdx;
            buf = g_history[std::size_t(histIdx)];
        }
        else
        {
            histIdx = int(g_history.size());
            buf = draft;
        }
        pos = buf.size();
    }

    std::string LongestCommonPrefix(const std::vector<std::string> &v)
    {
        if(v.empty()) return std::string();
        std::string p = v[0];
        for(std::size_t k = 1; k < v.size(); ++k)
        {
            std::size_t i = 0;
            while(i < p.size() && i < v[k].size() && p[i] == v[k][i]) ++i;
            p.resize(i);
        }
        return p;
    }

    void Render(const std::string &prompt, const std::string &buf, std::size_t pos)
    {
        const std::size_t cols = TerminalColumns();
        const std::size_t width = cols > 2 ? cols - 1 : 1;
        const std::string full = prompt + buf;
        const std::size_t target =
            std::min(prompt.size() + pos, full.size());
        const std::size_t targetRow = target == 0 ? 0 : (target - 1) / width;
        const std::size_t targetCol = target == 0 ? 0 : (target - 1) % width + 1;

        if(g_lastRows > 0)
            std::cout << "\x1b[" << g_lastRows << "A";
        std::cout << "\r\x1b[J";

        for(std::size_t i = 0; i < full.size(); i += width)
        {
            if(i != 0)
                std::cout << "\r\n";
            std::cout.write(full.data() + std::ptrdiff_t(i),
                            std::streamsize(std::min(width, full.size() - i)));
        }

        const std::size_t endRow = full.empty() ? 0 : (full.size() - 1) / width;
        if(endRow > targetRow)
            std::cout << "\x1b[" << (endRow - targetRow) << "A";
        std::cout << '\r';
        if(targetCol > 0)
            std::cout << "\x1b[" << targetCol << "C";
        g_lastRows = targetRow;
        std::cout << std::flush;
    }

    void DoCompletion(const std::string &prompt, std::string &buf, std::size_t &pos)
    {
        if(!g_completer) return;
        std::vector<std::string> cands = g_completer(buf);
        if(cands.empty())
        {
            std::cout << '\a' << std::flush;
            return;
        }
        if(cands.size() == 1)
        {
            buf = cands[0];
            pos = buf.size();
            Render(prompt, buf, pos);
            return;
        }

        std::string common = LongestCommonPrefix(cands);
        if(common.size() > buf.size())
        {
            buf = common;
            pos = buf.size();
        }

        Render(prompt, buf, buf.size());
        std::cout << "\r\n";
        g_lastRows = 0;
        for(std::size_t i = 0; i < cands.size(); ++i)
        {
            if(i != 0) std::cout << "  ";
            std::cout << cands[i];
        }
        std::cout << "\r\n";
        g_lastRows = 0;
        Render(prompt, buf, pos);
    }

#ifdef _WIN32

    bool EnableVt()
    {
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        if(!GetConsoleMode(out, &mode)) return false;
        return SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
    }

    struct WinRaw
    {
        HANDLE in = INVALID_HANDLE_VALUE;
        DWORD oldMode = 0;
        bool active = false;

        WinRaw()
        {
            in = GetStdHandle(STD_INPUT_HANDLE);
            if(!GetConsoleMode(in, &oldMode)) return;
            DWORD m = oldMode;
            m &= ~(DWORD)(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_QUICK_EDIT_MODE);
            m |= ENABLE_EXTENDED_FLAGS;
            if(SetConsoleMode(in, m)) active = true;
        }

        ~WinRaw()
        {
            if(active) SetConsoleMode(in, oldMode);
        }
    };

    int CtrlCode(WORD vk)
    {
        if(vk >= 'A' && vk <= 'Z') return int(vk - 'A' + 1);
        return 0;
    }

    void AppendWChar(std::string &buf, std::size_t &pos, wchar_t wc)
    {
        char tmp[8];
        int n = WideCharToMultiByte(CP_UTF8, 0, &wc, 1, tmp, sizeof(tmp), nullptr, nullptr);
        if(n <= 0) return;
        buf.insert(buf.begin() + std::ptrdiff_t(pos), tmp, tmp + n);
        pos += std::size_t(n);
    }

    bool ReadLineImpl(const std::string &prompt, std::string &out)
    {
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
        DWORD mode = 0;
        if(!GetConsoleMode(in, &mode) || !EnableVt())
        {
            std::cout << prompt << std::flush;
            return bool(std::getline(std::cin, out));
        }

        WinRaw raw;
        if(!raw.active)
        {
            std::cout << prompt << std::flush;
            return bool(std::getline(std::cin, out));
        }

        std::string buf;
        std::size_t pos = 0;
        int histIdx = int(g_history.size());
        std::string draft;
        Render(prompt, buf, pos);

        for(;;)
        {
            INPUT_RECORD rec;
            DWORD n = 0;
            if(!ReadConsoleInputW(in, &rec, 1, &n))
            {
                g_lastRows = 0;
                std::cout << "\r\n";
                return false;
            }
            if(rec.EventType != KEY_EVENT) continue;
            const KEY_EVENT_RECORD &k = rec.Event.KeyEvent;
            if(!k.bKeyDown) continue;

            WORD vk = k.wVirtualKeyCode;
            DWORD ctrl = k.dwControlKeyState;
            bool hasCtrl = (ctrl & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
            bool hasAlt = (ctrl & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0;
            int rep = k.wRepeatCount > 0 ? int(k.wRepeatCount) : 1;

            for(int r = 0; r < rep; ++r)
            {
                wchar_t wc = k.uChar.UnicodeChar;

                if(vk == VK_RETURN || wc == L'\r' || wc == L'\n')
                {
                    g_lastRows = 0;
                    std::cout << "\r\n";
                    out = buf;
                    return true;
                }

                int cc = hasCtrl ? CtrlCode(vk) : 0;
                if(wc == 3 || cc == 3)
                {
                    g_lastRows = 0;
                    std::cout << "^C\r\n";
                    out.clear();
                    return true;
                }
                if(wc == 4 || cc == 4)
                {
                    if(buf.empty()) { g_lastRows = 0; std::cout << "\r\n"; return false; }
                    if(pos < buf.size()) { buf.erase(pos, 1); Render(prompt, buf, pos); }
                    continue;
                }
                if(wc == 1 || cc == 1) { pos = 0; Render(prompt, buf, pos); continue; }
                if(wc == 5 || cc == 5) { pos = buf.size(); Render(prompt, buf, pos); continue; }
                if(wc == 11 || cc == 11) { buf.erase(pos); Render(prompt, buf, pos); continue; }
                if(wc == 21 || cc == 21) { buf.erase(0, pos); pos = 0; Render(prompt, buf, pos); continue; }
                if(wc == 12 || cc == 12)
                {
                    std::cout << "\x1b[2J\x1b[H";
                    g_lastRows = 0;
                    Render(prompt, buf, pos);
                    continue;
                }
                if(wc == 23 || cc == 23)
                {
                    std::size_t start = WordLeft(buf, pos);
                    buf.erase(start, pos - start);
                    pos = start;
                    Render(prompt, buf, pos);
                    continue;
                }
                if(wc == 16 || cc == 16)
                {
                    HistoryUp(buf, pos, histIdx, draft);
                    Render(prompt, buf, pos);
                    continue;
                }
                if(wc == 14 || cc == 14)
                {
                    HistoryDown(buf, pos, histIdx, draft);
                    Render(prompt, buf, pos);
                    continue;
                }

                if(wc == 9 || vk == VK_TAB) { DoCompletion(prompt, buf, pos); continue; }
                if(vk == VK_BACK || wc == 8)
                {
                    if(hasCtrl || hasAlt)
                    {
                        std::size_t start = WordLeft(buf, pos);
                        buf.erase(start, pos - start);
                        pos = start;
                    }
                    else if(pos > 0)
                    {
                        buf.erase(pos - 1, 1);
                        --pos;
                    }
                    Render(prompt, buf, pos);
                    continue;
                }
                if(vk == VK_LEFT)
                {
                    pos = (hasCtrl || hasAlt) ? WordLeft(buf, pos)
                        : (pos > 0 ? pos - 1 : 0);
                    Render(prompt, buf, pos);
                    continue;
                }
                if(vk == VK_RIGHT)
                {
                    pos = (hasCtrl || hasAlt) ? WordRight(buf, pos)
                        : (pos < buf.size() ? pos + 1 : pos);
                    Render(prompt, buf, pos);
                    continue;
                }
                if(vk == VK_HOME) { pos = 0; Render(prompt, buf, pos); continue; }
                if(vk == VK_END) { pos = buf.size(); Render(prompt, buf, pos); continue; }
                if(vk == VK_DELETE)
                {
                    if(pos < buf.size()) { buf.erase(pos, 1); Render(prompt, buf, pos); }
                    continue;
                }
                if(vk == VK_UP)
                {
                    HistoryUp(buf, pos, histIdx, draft);
                    Render(prompt, buf, pos);
                    continue;
                }
                if(vk == VK_DOWN)
                {
                    HistoryDown(buf, pos, histIdx, draft);
                    Render(prompt, buf, pos);
                    continue;
                }

                if(!hasCtrl && !hasAlt && wc >= 32)
                {
                    AppendWChar(buf, pos, wc);
                    Render(prompt, buf, pos);
                }
            }
        }
    }

#else

    struct RawMode
    {
        termios old;
        bool active = false;

        RawMode()
        {
            if(tcgetattr(STDIN_FILENO, &old) != 0) return;
            termios raw = old;
            raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO | ISIG);
            raw.c_iflag &= ~(tcflag_t)(IXON | ICRNL);
            raw.c_cc[VMIN] = 1;
            raw.c_cc[VTIME] = 0;
            if(tcsetattr(STDIN_FILENO, TCSANOW, &raw) == 0) active = true;
        }

        ~RawMode()
        {
            if(active) tcsetattr(STDIN_FILENO, TCSANOW, &old);
        }
    };

    bool ReadByte(unsigned char &c)
    {
        ssize_t n = read(STDIN_FILENO, &c, 1);
        return n == 1;
    }

    bool ReadLineImpl(const std::string &prompt, std::string &out)
    {
        if(!isatty(STDIN_FILENO))
        {
            std::cout << prompt << std::flush;
            return bool(std::getline(std::cin, out));
        }

        RawMode raw;
        if(!raw.active)
        {
            std::cout << prompt << std::flush;
            return bool(std::getline(std::cin, out));
        }

        std::string buf;
        std::size_t pos = 0;
        int histIdx = int(g_history.size());
        std::string draft;
        Render(prompt, buf, pos);

        for(;;)
        {
            unsigned char c = 0;
            if(!ReadByte(c)) { g_lastRows = 0; std::cout << "\n"; return false; }

            if(c == '\r' || c == '\n')
            {
                g_lastRows = 0;
                std::cout << "\r\n";
                out = buf;
                return true;
            }
            if(c == 3)
            {
                g_lastRows = 0;
                std::cout << "^C\r\n";
                out.clear();
                return true;
            }
            if(c == 4)
            {
                if(buf.empty()) { g_lastRows = 0; std::cout << "\r\n"; return false; }
                if(pos < buf.size()) { buf.erase(pos, 1); Render(prompt, buf, pos); }
                continue;
            }
            if(c == 127 || c == 8)
            {
                if(pos > 0) { buf.erase(pos - 1, 1); --pos; Render(prompt, buf, pos); }
                continue;
            }
            if(c == 1) { pos = 0; Render(prompt, buf, pos); continue; }
            if(c == 5) { pos = buf.size(); Render(prompt, buf, pos); continue; }
            if(c == 11) { buf.erase(pos); Render(prompt, buf, pos); continue; }
            if(c == 12)
            {
                std::cout << "\x1b[2J\x1b[H";
                g_lastRows = 0;
                Render(prompt, buf, pos);
                continue;
            }
            if(c == 21) { buf.erase(0, pos); pos = 0; Render(prompt, buf, pos); continue; }
            if(c == 23)
            {
                std::size_t start = WordLeft(buf, pos);
                buf.erase(start, pos - start);
                pos = start;
                Render(prompt, buf, pos);
                continue;
            }
            if(c == 16)
            {
                HistoryUp(buf, pos, histIdx, draft);
                Render(prompt, buf, pos);
                continue;
            }
            if(c == 14)
            {
                HistoryDown(buf, pos, histIdx, draft);
                Render(prompt, buf, pos);
                continue;
            }
            if(c == 9) { DoCompletion(prompt, buf, pos); continue; }
            if(c == 27)
            {
                unsigned char a = 0;
                if(!ReadByte(a)) continue;
                if(a == '[' || a == 'O')
                {
                    std::string seq;
                    while(seq.size() < 16)
                    {
                        unsigned char b = 0;
                        if(!ReadByte(b)) break;
                        seq.push_back(char(b));
                        if(b >= 0x40 && b <= 0x7E) break;
                    }
                    if(seq.empty())
                        continue;
                    char final = seq.back();
                    bool word = seq.find(";3") != std::string::npos ||
                                seq.find(";5") != std::string::npos;
                    if(final == 'A')
                    {
                        HistoryUp(buf, pos, histIdx, draft);
                    }
                    else if(final == 'B')
                    {
                        HistoryDown(buf, pos, histIdx, draft);
                    }
                    else if(final == 'C')
                    {
                        pos = word ? WordRight(buf, pos)
                                   : (pos < buf.size() ? pos + 1 : pos);
                    }
                    else if(final == 'D')
                    {
                        pos = word ? WordLeft(buf, pos)
                                   : (pos > 0 ? pos - 1 : 0);
                    }
                    else if(final == 'H' || seq == "1~" || seq == "7~")
                    {
                        pos = 0;
                    }
                    else if(final == 'F' || seq == "4~" || seq == "8~")
                    {
                        pos = buf.size();
                    }
                    else if(seq == "3~")
                    {
                        if(pos < buf.size())
                            buf.erase(pos, 1);
                    }
                }
                else if(a == 'b')
                {
                    pos = WordLeft(buf, pos);
                }
                else if(a == 'f')
                {
                    pos = WordRight(buf, pos);
                }
                else if(a == 127 || a == 8)
                {
                    std::size_t start = WordLeft(buf, pos);
                    buf.erase(start, pos - start);
                    pos = start;
                }
                Render(prompt, buf, pos);
                continue;
            }
            if(c >= 32 && c < 127)
            {
                buf.insert(buf.begin() + std::ptrdiff_t(pos), char(c));
                ++pos;
                Render(prompt, buf, pos);
            }
        }
    }

#endif
}

namespace LineEditor
{
    void SetCompleter(Completer fn)
    {
        g_completer = std::move(fn);
    }

    bool ReadLine(const std::string &prompt, std::string &out)
    {
        return ReadLineImpl(prompt, out);
    }

    void AddHistory(const std::string &line)
    {
        if(line.empty()) return;
        if(!g_history.empty() && g_history.back() == line) return;
        g_history.push_back(line);
        if(g_history.size() > kMaxHistory)
            g_history.erase(g_history.begin(), g_history.begin() + std::ptrdiff_t(g_history.size() - kMaxHistory));
    }

    void LoadHistory(const std::string &path)
    {
        std::ifstream in(path);
        if(!in) return;
        std::string line;
        while(std::getline(in, line))
        {
            if(!line.empty()) g_history.push_back(line);
        }
        if(g_history.size() > kMaxHistory)
            g_history.erase(g_history.begin(), g_history.begin() + std::ptrdiff_t(g_history.size() - kMaxHistory));
    }

    std::vector<std::string> History()
    {
        return g_history;
    }

    void SaveHistory(const std::string &path)
    {
        std::ofstream out(path);
        if(!out) return;
        std::size_t start = 0;
        if(g_history.size() > kMaxHistory) start = g_history.size() - kMaxHistory;
        for(std::size_t i = start; i < g_history.size(); ++i)
            out << g_history[i] << "\n";
    }
}
