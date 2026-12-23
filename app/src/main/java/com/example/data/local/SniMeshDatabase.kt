package io.github.i7m7r8.snimesh.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        ClientProfileEntity::class,
        MeshNodeEntity::class,
        SniPresetEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class SniMeshDatabase : RoomDatabase() {
    abstract fun profileDao(): ProfileDao
    abstract fun meshNodeDao(): MeshNodeDao
    abstract fun sniPresetDao(): SniPresetDao

    companion object {
        @Volatile
        private var INSTANCE: SniMeshDatabase? = null

        fun getInstance(context: Context): SniMeshDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    SniMeshDatabase::class.java,
                    "snimesh_vpn.db"
                ).build().also { INSTANCE = it }
            }
        }
    }
}
