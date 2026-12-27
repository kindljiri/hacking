var dialog = require("dialog");

var ip = dialog.prompt("IP:")
var port = dialog.prompt("Port:");
if (ip && port) {
    console.log("Connecting to " + ip + ":" + port);
}

