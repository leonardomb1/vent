# The README's demo, recorded by tools/demo/record.sh in VHS's image:
# https://github.com/charmbracelet/vhs
Output out/demo.gif

Set Shell "bash"
Set FontSize 17
Set Width 1240
Set Height 600
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 28ms
Set WindowBar Colorful

Hide
Type "export PATH=/work:$PATH PS1='$ ' && clear"
Enter
Sleep 300ms
Show

Sleep 500ms
Type "cat queries/survival.sql"
Sleep 300ms
Enter
Sleep 5s

Type "vent http queries --log-file vent.log &"
Sleep 300ms
Enter
Sleep 1.5s

Type "curl -s '127.0.0.1:8080/v1/q/survival?class=1' | jq -c '.rows[]'"
Sleep 300ms
Enter
Sleep 3s

Type "curl -s '127.0.0.1:8080/v1/q/survival?class=first' | jq -c .error"
Sleep 300ms
Enter
Sleep 3.5s

Ctrl+L
Type "# the same folder as tools for an AI assistant: what it calls over MCP"
Enter
Type `mcp find '{"words": "titanic passengers"}'`
Sleep 300ms
Enter
Sleep 3.5s

Type `mcp run '{"name": "survival", "params": {"class": 3}}'`
Sleep 300ms
Enter
Sleep 6s
