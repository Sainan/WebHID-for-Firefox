# WebHID for Firefox

A WebExtension & server that work together to provide WebHID APIs on Firefox. 

## Installation

1. [Get the extension on addons.mozilla.org.](https://addons.mozilla.org/en-GB/firefox/addon/webhid-for-firefox/)
2. Grab the WebHID-for-Firefox-Server executable from [the latest release](https://github.com/Sainan/WebHID-for-Firefox/releases).
3. (Optional, Windows) If you want the server to start with your PC, move the executable to the `%appdata%\Microsoft\Windows\Start Menu\Programs\Start-up` folder.
4. (MacOS) Add `127-0-0-1.faketls.com` to your /etc/hosts so that it will resolve to 127.0.0.1 as MacOS will otherwise fail resolving a hostname to 127.0.0.1.
5. Run the executable to start the server.
	- Note that the server is designed to run in the background, so it will not do anything noticable once started. If you want to be sure it's running, you can check the task manager.
	- (Linux) You may need to run the server as root or add specific udev rules for full HID access.
