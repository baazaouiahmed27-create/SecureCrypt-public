package com.securecrypt.app
class AppError(key: String, vararg args: Any) : IllegalStateException(key)
object Err { fun msg(key: String, vararg args: Any) = key }
fun schemeLabel(s: Scheme) = s.name
