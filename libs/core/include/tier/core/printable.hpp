#pragma once

#include <string>
#include <string_view>

namespace tier::core {

// Text from someone else (a message, a memo, an asset's name) made safe to
// print to a terminal: it can neither drive the terminal (escape sequences such
// as OSC 52, which writes the clipboard) nor fake lines of our own output.
// Control characters other than tab - C0, DEL and the C1 range U+0080..U+009F -
// are shown as \n, \r or \xHH / \u00HH, and so is every byte that is not valid
// UTF-8. Valid UTF-8 text otherwise passes unchanged.
[[nodiscard]] std::string printable(std::string_view text);

}  // namespace tier::core
