set -euo pipefail
sdk=$ANDROID_HOME
bt=$(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V |tail -1)
jar=$(find "$sdk/platforms" -name android.jar | sort -V |tail -1)
mkdir -p tmp/classes tmp/dex
javac --release 11 -cp "$jar" -d tmp/classes *.java
"$bt/d8" --min-api 29 --lib "$jar" --output tmp/dex tmp/classes/org/example/m2test/*.class
"$bt/aapt2" link -I "$jar" --manifest AndroidManifest.xml -o tmp/base.apk
(cd tmp/dex; zip -q ../base.apk classes.dex)
"$bt/zipalign" -f 4 tmp/base.apk tmp/aligned.apk
keytool -genkeypair -keystore tmp/test.jks -alias trial -storepass android -keypass android -dname CN=Ephemeral -keyalg RSA -validity 2
"$bt/apksigner" sign --ks tmp/test.jks --ks-pass pass:android --out tmp/trial.apk tmp/aligned.apk
"$bt/apksigner" verify tmp/trial.apk
sha256sum tmp/trial.apk tmp/dex/classes.dex *.java AndroidManifest.xml > out/test-build
