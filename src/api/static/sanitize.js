/* Local allow-list sanitizer. No network, no third-party script. */
(function (global) {
  function escapeText(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function appendInline(parent, source) {
    var pattern = /(`[^`]+`|\*\*[^*]+\*\*)/g;
    var last = 0;
    var match;
    while ((match = pattern.exec(source))) {
      if (match.index > last) {
        parent.appendChild(document.createTextNode(source.slice(last, match.index)));
      }
      var token = match[0];
      var node;
      if (token.charAt(0) === "`") {
        node = document.createElement("code");
        node.textContent = token.slice(1, -1);
      } else {
        node = document.createElement("strong");
        node.textContent = token.slice(2, -2);
      }
      parent.appendChild(node);
      last = match.index + token.length;
    }
    if (last < source.length) {
      parent.appendChild(document.createTextNode(source.slice(last)));
    }
  }

  function setSafeMarkdown(element, source) {
    element.replaceChildren();
    var text = String(source == null ? "" : source);
    var lines = text.split("\n");
    lines.forEach(function (line, index) {
      appendInline(element, line);
      if (index < lines.length - 1) {
        element.appendChild(document.createElement("br"));
      }
    });
  }

  global.WatcherSafe = {
    escapeText: escapeText,
    setSafeMarkdown: setSafeMarkdown
  };
})(window);
