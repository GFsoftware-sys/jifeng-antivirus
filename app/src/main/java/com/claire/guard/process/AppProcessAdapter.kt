package com.claire.guard.process

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.claire.guard.R

/**
 * 应用进程列表适配器：按应用聚合，点击展开进程明细，长按弹右键菜单。
 * 只做视图绑定，所有动作通过回调抛给 Controller。
 */
class AppProcessAdapter(
    private val onLongPress: (View, AppProcessItem) -> Unit
) : RecyclerView.Adapter<AppProcessAdapter.VH>() {

    private val data = ArrayList<AppProcessItem>()
    private val expanded = HashSet<String>()

    fun submit(list: List<AppProcessItem>) {
        data.clear()
        data.addAll(list)
        expanded.retainAll(data.map { it.packageName }.toSet())
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val v = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_app_process, parent, false)
        return VH(v)
    }

    override fun getItemCount(): Int = data.size

    override fun onBindViewHolder(holder: VH, position: Int) {
        holder.bind(data[position])
    }

    inner class VH(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val icon: ImageView = itemView.findViewById(R.id.item_icon)
        private val label: TextView = itemView.findViewById(R.id.item_label)
        private val summary: TextView = itemView.findViewById(R.id.item_summary)
        private val state: TextView = itemView.findViewById(R.id.item_state)
        private val row: LinearLayout = itemView.findViewById(R.id.item_row)
        private val children: LinearLayout = itemView.findViewById(R.id.item_children)

        fun bind(item: AppProcessItem) {
            icon.setImageDrawable(item.icon)
            label.text = item.label

            val procCount = item.processes.size
            summary.text = buildString {
                append("UID ").append(item.uid)
                if (procCount > 0) append(" · ").append(procCount).append(" 个进程")
                else append(" · 进程信息不可用")
            }

            state.text = when {
                !item.operable -> "受保护"
                item.isForeground -> "前台"
                else -> "后台"
            }
            state.setTextColor(
                if (item.operable && item.isForeground) 0xFFC62828.toInt()
                else 0xFF8A8A8A.toInt()
            )

            val isExpanded = expanded.contains(item.packageName)
            children.visibility = if (isExpanded) View.VISIBLE else View.GONE
            if (isExpanded) fillChildren(item)

            row.setOnClickListener {
                val pos = bindingAdapterPosition
                if (pos == RecyclerView.NO_POSITION) return@setOnClickListener
                if (expanded.contains(item.packageName)) {
                    expanded.remove(item.packageName)
                } else {
                    expanded.add(item.packageName)
                }
                notifyItemChanged(pos)
            }
            row.setOnLongClickListener {
                onLongPress(row, item)
                true
            }
        }

        /** 展开后填充进程明细：进程名 / PID / UID / 前后台状态。 */
        private fun fillChildren(item: AppProcessItem) {
            children.removeAllViews()
            if (item.processes.isEmpty()) {
                children.addView(makeLine("进程信息不可用（系统限制，仅能列出应用）", true))
                return
            }
            for (p in item.processes) {
                val text = p.name + "\nPID " + p.pid + " · UID " + p.uid + " · " +
                        (if (p.foreground) "前台" else "后台")
                children.addView(makeLine(text, false))
            }
        }

        private fun makeLine(text: String, muted: Boolean): TextView {
            val tv = TextView(itemView.context)
            tv.text = text
            tv.textSize = 11f
            tv.setTextColor(if (muted) 0xFF8A8A8A.toInt() else 0xFF424242.toInt())
            tv.setPadding(0, 4, 0, 4)
            tv.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            return tv
        }
    }
}
