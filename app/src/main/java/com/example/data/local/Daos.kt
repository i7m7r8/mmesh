package io.github.i7m7r8.snimesh.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface ProfileDao {
    @Query("SELECT * FROM client_profiles ORDER BY updatedAt DESC")
    fun observeAll(): Flow<List<ClientProfileEntity>>

    @Query("SELECT * FROM client_profiles ORDER BY updatedAt DESC")
    suspend fun getAll(): List<ClientProfileEntity>

    @Query("SELECT * FROM client_profiles WHERE id = :id LIMIT 1")
    suspend fun getById(id: Long): ClientProfileEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: ClientProfileEntity): Long

    @Update
    suspend fun update(entity: ClientProfileEntity)

    @Query("UPDATE client_profiles SET lastLatencyMs = :latencyMs, lastPingError = :error WHERE id = :id")
    suspend fun updateLatency(id: Long, latencyMs: Long?, error: String?)

    @Query("DELETE FROM client_profiles WHERE id = :id")
    suspend fun deleteById(id: Long)
}

@Dao
interface MeshNodeDao {
    @Query("SELECT * FROM mesh_nodes ORDER BY virtualIp ASC")
    fun observeAll(): Flow<List<MeshNodeEntity>>

    @Query("SELECT * FROM mesh_nodes ORDER BY virtualIp ASC")
    suspend fun getAll(): List<MeshNodeEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: MeshNodeEntity): Long

    @Query("UPDATE mesh_nodes SET isOnline = :online, latencyMs = :latencyMs, lastSeenAt = :lastSeenAt WHERE id = :id")
    suspend fun updatePing(id: Long, online: Boolean, latencyMs: Long?, lastSeenAt: Long?)

    @Query("DELETE FROM mesh_nodes WHERE id = :id")
    suspend fun deleteById(id: Long)
}

@Dao
interface SniPresetDao {
    @Query("SELECT * FROM sni_presets ORDER BY domain ASC")
    fun observeAll(): Flow<List<SniPresetEntity>>

    @Query("SELECT COUNT(*) FROM sni_presets")
    suspend fun count(): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(items: List<SniPresetEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: SniPresetEntity): Long

    @Query("DELETE FROM sni_presets WHERE id = :id")
    suspend fun deleteById(id: Long)
}
