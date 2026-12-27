package com.example.data.firebase

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.util.Log
import androidx.credentials.ClearCredentialStateRequest
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.NoCredentialException
import com.example.R
import com.google.android.libraries.identity.googleid.GetGoogleIdOption
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseUser
import com.google.firebase.auth.GoogleAuthProvider
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withContext

fun Context?.findActivity(): Activity? {
    var ctx = this
    while (ctx is ContextWrapper) {
        if (ctx is Activity) return ctx
        ctx = ctx.baseContext
    }
    return null
}

object GoogleAuthHelper {

    private const val TAG = "GoogleAuthHelper"

    suspend fun attemptAutoSignIn(context: Context): FirebaseUser? {
        val existing = FirebaseAuth.getInstance().currentUser
        if (existing != null) return existing
        val activity = context.findActivity() ?: return null
        val clientId = runCatching { context.getString(R.string.default_web_client_id) }.getOrNull()
        if (clientId.isNullOrBlank()) return null

        return try {
            val credentialManager = CredentialManager.create(activity)
            val option = GetGoogleIdOption.Builder()
                .setServerClientId(clientId)
                .setFilterByAuthorizedAccounts(true)
                .setAutoSelectEnabled(true)
                .build()
            val request = GetCredentialRequest.Builder()
                .addCredentialOption(option)
                .build()
            val result = credentialManager.getCredential(activity, request)
            val cred = result.credential
            if (cred is CustomCredential && cred.type == GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) {
                val googleCred = GoogleIdTokenCredential.createFrom(cred.data)
                val firebaseCred = GoogleAuthProvider.getCredential(googleCred.idToken, null)
                FirebaseAuth.getInstance().signInWithCredential(firebaseCred).await().user
            } else {
                null
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: NoCredentialException) {
            null
        } catch (e: Exception) {
            Log.d(TAG, "Silent auto sign-in skipped: ${e.message}")
            null
        }
    }

    suspend fun signInWithGoogle(context: Context): Result<FirebaseUser> {
        val activity = context.findActivity()
            ?: return Result.failure(IllegalStateException("Activity topilmadi"))
        val clientId = runCatching { context.getString(R.string.default_web_client_id) }.getOrNull()
        if (clientId.isNullOrBlank()) {
            val sha1 = getAppSigningSha1(context)
            val hint = if (sha1 != null) " (SHA-1: $sha1)" else ""
            return Result.failure(
                IllegalStateException(
                    "Google Sign-In sozlanmagan: app/google-services.json ni Firebase Console dan yuklang$hint"
                )
            )
        }

        val credentialManager = CredentialManager.create(activity)
        return try {
            val option = GetSignInWithGoogleOption.Builder(clientId).build()
            val request = GetCredentialRequest.Builder()
                .addCredentialOption(option)
                .build()
            val result = credentialManager.getCredential(activity, request)
            handleGoogleCredential(result.credential)
        } catch (e: CancellationException) {
            throw e
        } catch (e: GetCredentialCancellationException) {
            Result.failure(Exception("Google orqali kirish bekor qilindi"))
        } catch (firstErr: NoCredentialException) {
            Log.w(TAG, "GetSignInWithGoogleOption returned NoCredentialException; trying GetGoogleIdOption", firstErr)
            try {
                val fallbackOption = GetGoogleIdOption.Builder()
                    .setServerClientId(clientId)
                    .setFilterByAuthorizedAccounts(false)
                    .setAutoSelectEnabled(false)
                    .build()
                val fallbackRequest = GetCredentialRequest.Builder()
                    .addCredentialOption(fallbackOption)
                    .build()
                val result = credentialManager.getCredential(activity, fallbackRequest)
                handleGoogleCredential(result.credential)
            } catch (e: CancellationException) {
                throw e
            } catch (e: GetCredentialCancellationException) {
                Result.failure(Exception("Google orqali kirish bekor qilindi"))
            } catch (fallbackErr: Exception) {
                Log.e(TAG, "Google sign-in fallback failed", fallbackErr)
                Result.failure(formatGoogleSignInError(context, fallbackErr))
            }
        } catch (e: Exception) {
            Log.e(TAG, "Google sign-in failed", e)
            Result.failure(formatGoogleSignInError(context, e))
        }
    }

    private suspend fun handleGoogleCredential(cred: androidx.credentials.Credential): Result<FirebaseUser> {
        return if (cred is CustomCredential && cred.type == GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) {
            val googleCred = GoogleIdTokenCredential.createFrom(cred.data)
            val firebaseCred = GoogleAuthProvider.getCredential(googleCred.idToken, null)
            val user = FirebaseAuth.getInstance().signInWithCredential(firebaseCred).await().user
            if (user != null) Result.success(user)
            else Result.failure(IllegalStateException("Foydalanuvchi ma'lumotlari olinmadi"))
        } else {
            Result.failure(IllegalStateException("Google hisob ma'lumoti noto'g'ri"))
        }
    }

    private fun formatGoogleSignInError(context: Context, error: Exception): Exception {
        val msg = error.message.orEmpty()
        val sha1 = getAppSigningSha1(context)
        val looksLikeShaError = msg.contains("28444") ||
            msg.contains("DEVELOPER_ERROR", ignoreCase = true) ||
            msg.contains("reauth", ignoreCase = true) ||
            msg.contains("10:", ignoreCase = true) ||
            msg.contains("not authorized", ignoreCase = true) ||
            error is NoCredentialException
        return if (looksLikeShaError && !sha1.isNullOrBlank()) {
            Exception(
                "Firebase Console da Google Sign-In SHA-1 kaliti mos kelmadi. " +
                    "Shu SHA-1 ni qo'shing: $sha1"
            )
        } else {
            error
        }
    }

    @Suppress("DEPRECATION")
    private fun getAppSigningSha1(context: Context): String? {
        return runCatching {
            val pm = context.packageManager
            val certBytes = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(
                    context.packageName,
                    android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
                )
                info.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
            } else {
                val info = pm.getPackageInfo(
                    context.packageName,
                    android.content.pm.PackageManager.GET_SIGNATURES
                )
                info.signatures?.firstOrNull()?.toByteArray()
            } ?: return null
            val digest = java.security.MessageDigest.getInstance("SHA-1").digest(certBytes)
            digest.joinToString(":") { "%02X".format(it) }
        }.getOrNull()
    }

    suspend fun signOut(context: Context) {
        withContext(NonCancellable) {
            runCatching {
                val cm = CredentialManager.create(context)
                cm.clearCredentialState(ClearCredentialStateRequest())
            }
            runCatching { FirebaseAuth.getInstance().signOut() }
        }
    }
}
