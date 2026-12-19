name: Android build worker
on:
  workflow_dispatch:
  schedule:
    - cron: '7 * * * *'
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 90
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '17'
      - uses: gradle/actions/setup-gradle@v4
        with:
          gradle-version: '8.13'
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.3'
          extensions: curl, gd, mbstring, openssl, sodium
      - name: Android SDK and bundletool
        run: |
          SDKM="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
          (yes | "$SDKM" --licenses > /dev/null) || true
          PKGS=("platforms;android-36" "build-tools;36.0.0" "build-tools;35.0.0")
          "$SDKM" "${PKGS[@]}" || sudo "$SDKM" "${PKGS[@]}"
          curl -fL https://github.com/google/bundletool/releases/download/1.18.1/bundletool-all-1.18.1.jar -o "$RUNNER_TEMP/bundletool.jar"
      - name: Run the worker
        env:
          BASE_URL: ${{ secrets.BASE_URL }}
          WORKER_SECRET: ${{ secrets.WORKER_SECRET }}
        run: |
          export BUNDLETOOL="$RUNNER_TEMP/bundletool.jar"
          export BUILD_TOOLS="$ANDROID_HOME/build-tools/36.0.0"
          php index.php worker-remote --once --minutes=10
