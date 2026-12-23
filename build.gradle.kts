plugins {
  alias(libs.plugins.android.application) apply false
  alias(libs.plugins.kotlin.compose) apply false
  alias(libs.plugins.google.devtools.ksp) apply false
}

// On GitHub Actions, surface the root-cause failure chain as a workflow
// annotation (visible via the check-runs annotations API) so a red build is
// diagnosable without authenticated log access. No-op locally.
if (System.getenv("GITHUB_ACTIONS") == "true") {
  gradle.buildFinished {
    val failure = failure
    if (failure != null) {
      val chain = generateSequence(failure as Throwable?) { it.cause }
        .take(6)
        .joinToString(" <- ") { "${it.javaClass.simpleName}: ${it.message}" }
      val escaped = chain
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .take(4000)
      println("::error title=Gradle build failed::$escaped")
    }
  }
}
