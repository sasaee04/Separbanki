@rem Gradle startup script for Windows (Separ Banki Android)
@if "%DEBUG%"=="" @echo off
setlocal

set DIRNAME=%~dp0
set APP_HOME=%DIRNAME%
set WRAPPER_JAR=%APP_HOME%\gradle\wrapper\gradle-wrapper.jar

if not exist "%WRAPPER_JAR%" (
    where gradle >nul 2>nul
    if %ERRORLEVEL% equ 0 (
        echo Bootstrapping gradle-wrapper.jar using local gradle...
        pushd "%APP_HOME%"
        call gradle wrapper --gradle-version 8.11.1
        popd
    ) else (
        echo ERROR: gradle\wrapper\gradle-wrapper.jar is missing and gradle is not in PATH.
        echo Install Gradle 8.11+ or open android-app in Android Studio.
        exit /b 1
    )
)

set JAVACMD=java.exe
if defined JAVA_HOME set JAVACMD=%JAVA_HOME%\bin\java.exe

"%JAVACMD%" %DEFAULT_JVM_OPTS% %JAVA_OPTS% %GRADLE_OPTS% "-Dorg.gradle.appname=gradlew" -classpath "%WRAPPER_JAR%" org.gradle.wrapper.GradleWrapperMain %*
endlocal
