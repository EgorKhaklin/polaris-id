# The wallet as an Android app (lab)

Lab work, experimental, on test IDs. The [engine](../engine/README.md) inside an app, with the screens a person sees.

## What it does

- **The engine's own sources.** The build compiles `../engine/src/main/kotlin` where it stands. The app adds the phone's
  key store, the phone's unlock, the screens and who may hand it a request. What a request must be is the engine's to say.
- **Ask.** The screen names who asks, from the certificate that signed the request. For a page that signed nothing it shows
  the page's address and says that who runs it is not proven. It shows where the answer goes, and every claim about the
  person that would leave, with its value: what was asked for, and what leaves beside it because the ID cannot be shown
  without it. A name the app has no word for is shown as it is, a picture by its size. As long as something stands below
  the edge of the screen, the screen says so.
- **Unlock.** The holder keys are made in the phone's key store, which lets a key make one signature for one unlock with the
  phone's PIN, pattern or password. The unlock is asked for after the person presses Share, by the system's own prompt. The
  app takes yes or no from it and leaves the word on how it was unlocked; what the phone reads stays with the phone.
- **A finger or a face is the holder's choice.** A switch beside the IDs lets one unlock too. It is off until the person turns
  it on, and says what it gives up. Turning it on or off asks for the PIN, pattern or password itself. Turned on, it counts for
  the IDs added from then on: the key store holds each key to what was chosen when the key was made. Turned off, it ends for all
  of them, because the prompt no longer offers it, and turned on again it counts only for the IDs added after that. The PIN
  opens every ID, whatever was chosen. Who issues an ID gets its public key and no word about the choice, and an answer is the
  same whichever way it was unlocked.
- **Answer.** One encrypted answer is posted, or the holder's no. If the unlock is given up, nothing is posted. Once a
  post has begun, no screen says that nothing left.
- **By a link or by a page.** [MainActivity](src/main/kotlin/MainActivity.kt) takes a verifier's `haip-vp:` link.
  [PageActivity](src/main/kotlin/PageActivity.kt) takes a web page's request (the Digital Credentials API), which the phone's
  credential service hands over. It takes a request only if the result goes straight to that service, by package and
  certificate, and only with the number of an entry it gave the service itself. The numbers are random, and the app tells
  them to nobody else. It takes the page's origin from Chrome alone, by its package and certificate. The names and
  certificates are in [Callers.kt](src/main/kotlin/Callers.kt).
- **What the person picked.** The phone lists the IDs that fit a page's request, and the person picks there. The request then
  reaches what was picked and no other ID. If that does not fit, the request is refused.
- **What a page sees of a no.** A declined request, a refused one, a yes that came too late and the back button all end in the
  same cancellation, without a reason.
- **What the phone's service is told is the holder's choice.** To offer this wallet to a page, the service needs an entry for
  each ID. The entry alone tells it what kind of ID the person holds, a driver's license for example. So it gets none until
  the person turns on the second switch beside the IDs, which says what the phone then learns. Turned off, the app takes every
  entry back, and from that moment refuses a request that comes for one. If the service does not give them back, the switch
  stays on, and the service hears of no other ID. A verifier's link needs no entry and works either way.
- **What an entry says.** [Registry](src/main/kotlin/Registry.kt) gives the service the wallet's name and icon, the type of the
  ID, the names of its claims, the words the app shows for the type and for each name, and a random number. The place for a
  claim's value stays empty. The matching itself is the androidx library's own program, handed over with the entries. While the
  switch is on, the service is told of every change of what the app holds. If the phone ends the app, the service still has its
  entries. At the next start the app's IDs are gone, the switch is off again, and the app tells the service to forget the
  entries. A request that comes for one of them is refused, whatever the service does.
- **Refuse.** A request the engine refuses is shown with its reason and its code, and with who asked if that was proven.
  The person can only close it. One whose sender is proven may then be told no, with nothing of the ID, and the screen says so.
- **One request at a time.** A second link that arrives while the person decides is dropped. Once a request has ended, a new
  link takes its place. A start from the list of recent apps does not open an old link again.
- **What the app keeps to itself.** No other app draws over its screens, and touches that passed through another window do
  not count. Backups and device transfers leave its files out. A release build keeps its screens out of screenshots.

Credentials are held in memory: they are gone when the app ends, and its next start deletes their keys. Outside the walk the
app holds no ID and is given no anchor, so it trusts no verifier and answers nothing.

## The walk

[walk.sh](walk.sh) builds the app on macOS, starts an emulator without a window, gives it a PIN and walks the app with test
IDs. Every library and build tool that Gradle downloads is held to the SHA-256 in
[gradle/verification-metadata.xml](gradle/verification-metadata.xml):

    export ANDROID_HOME=/abs/sdk JAVA_HOME=/abs/jdk-21 GRADLE=/abs/gradle/bin/gradle
    bash lab/wallet/android/walk.sh PICTURES [TEST]

`PICTURES` is the directory the screenshots are left in. A test that fails leaves a picture there too, with the window that was in
front. A walk on the emulator that fails leaves a folder of its own there, `stopped-` with the time: every look the script took at
the start, the emulator's log and, if the phone still answers, its log and what it showed. What the script needs is written at its
top. It downloads nothing itself; Gradle fetches the libraries and its build tools. The walk runs inside the app's process and plays the
issuer and the verifier with the engine's own test helpers, so the app has no entrance made for a test. It looks at the screen,
presses the buttons, types the PIN into the system's prompt, and opens what left with the verifier's key
([WalkTest.kt](src/androidTest/kotlin/WalkTest.kt)):

- show, ask, unlock, answer, once with a PID as `dc+sd-jwt` and once with a mobile driver's license as `mso_mdoc`
- show, decline: the one post is the refusal
- share, then give up the unlock: nothing is posted
- share after the two minutes a view is good for: nothing is posted
- five requests whose sender is not proven (another client ID scheme, another client ID in the link than in the object, a wrong and
  a missing `typ`, a changed signature): refused, and nothing is posted
- a request this phone holds no ID for, from a proven sender: refused, and Close tells them no
- a second link while the person decides, and another once the request has ended
- a start from the list of recent apps: nothing is fetched
- a request for more than fits the screen, a picture among it
- a request for no claims, which the screen says in words, once with an ID whose birth date always leaves, which it shows too
- a request for the vehicles a person may drive
- the app as installed, without an anchor: refused

[CallersTest](src/androidTest/kotlin/CallersTest.kt) starts the page route and looks at whom the app lets through, for which
entry, and at whose word on a page's origin counts: the browser's alone, by its name and its certificate.
[RegistryTest](src/androidTest/kotlin/RegistryTest.kt) stands in for the phone's service and looks at what it is told, and when:
nothing before the person allows it, every change from then on, and nothing is left with it once they take that back, even if
the app's screen is gone by then. A link that is refused before the service answered stays on the screen too.
The route as a whole needs a browser: [with Chrome](#with-chrome-on-a-phone-in-your-hand) walks it on a phone.

[KeyTest](src/androidTest/kotlin/KeyTest.kt) asks the phone's key store: a holder key signs nothing without an unlock, an
unlock counts for one signature, a new wallet's key opens to the PIN alone, and what an issuer is handed is the public key.

[FingerTest](src/androidTest/kotlin/FingerTest.kt) enrolls a finger in the phone's settings. The script lays it on the emulator's
sensor when a test asks for it:

- a new wallet: the prompt asks for the PIN, and the finger changes nothing
- the switch: a finger does not turn it on, the PIN does
- a verifier's link that comes while the phone asks for that PIN is not lost, and if it is refused, the refusal stays on the
  screen
- turned on, then off again: an ID added in between opens to the PIN alone, also once it is turned on again
- a screen that Android brings back after it ended the app: the switch is off, and no prompt comes up by itself
- turned on: the PIN opens an ID on a phone without a finger, and after five fingers that the phone refused
- the same request answered after a finger and after the PIN, for both kinds of ID: but for the holder's signature the two answers
  are the same

The engine's `X509TrustTest` and `HttpsTransportTest` run beside them, because the phone's platform has a certificate path
validator and a TLS of its own. One test of the second is left out: Java's proxy properties do not reach an ordinary socket
there, so it would show nothing.

The emulator is made for the run in a directory of its own and removed after it, and its usage statistics are off.

## With Chrome, on a phone in your hand

    bash lab/wallet/android/walk.sh PICTURES --phone SERIAL

[BrowserTest.kt](src/androidTest/kotlin/BrowserTest.kt) serves a page on the phone's own loopback address and opens it in
Chrome. The page asks, the phone's credential service offers the wallet, and the person at the phone chooses it and unlocks
with the PIN, pattern or password. Once they turn on the switch for a finger, get the IDs after that, and unlock with a finger.
The test looks at whether the service names the entry that was picked, and writes down what the page hears if no ID fits. It has
the page ask before the person allows the wallet to be listed, while they do, and after they took it back, and looks at whether
the phone lists it. The script prints what to press. It needs Google Play services, Chrome 141 or later, a screen lock and an
enrolled finger, takes pictures of the wallet's own screens only, and removes the app and its entries at the end.
