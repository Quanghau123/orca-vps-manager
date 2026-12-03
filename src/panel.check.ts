import { defineCheck } from 'orca/testing'

export default defineCheck({
  empty: {},
  configured: {
    storage: {
      'vps.hosts.v1': [
        {
          id: 'vps_prod_01',
          name: 'Prod Web 01',
          group: 'Production',
          tags: ['web', 'nginx'],
          host: '10.0.1.10',
          port: 22,
          username: 'deploy',
          authMethod: 'password',
          keyPath: null,
          notes: 'Máy chủ web chính',
          pinned: true,
          createdAt: 1700000000000,
          updatedAt: 1700000000000
        }
      ],
      'vps.snippets.v1': [
        {
          id: 'snp_nginx_log',
          name: 'Xem log Nginx',
          command: 'sudo tail -n 100 /var/log/nginx/error.log',
          group: 'Production',
          tags: ['nginx', 'logs'],
          description: 'Kiểm tra nhanh lỗi web',
          createdAt: 1700000000000,
          updatedAt: 1700000000000
        },
        {
          id: 'snp_clean_tmp',
          name: 'Dọn thư mục tạm',
          command: 'rm -rf /tmp/build-cache/*',
          group: 'Bảo trì',
          tags: ['cleanup'],
          description: 'Xóa cache build cũ',
          createdAt: 1700000000000,
          updatedAt: 1700000000000
        }
      ]
    },
    secrets: {
      'vps:vps_prod_01:password': 'demo-secret-value'
    }
  },
  missingAuth: {
    storage: {
      'vps.hosts.v1': [
        {
          id: 'vps_imported_01',
          name: 'Team Worker 01',
          group: 'Staging',
          tags: ['worker'],
          host: '10.0.2.20',
          port: 22,
          username: 'ubuntu',
          authMethod: 'none',
          keyPath: null,
          notes: 'Vừa nhập từ cấu hình team',
          pinned: false,
          createdAt: 1700000000000,
          updatedAt: 1700000000000
        },
        {
          id: 'vps_missing_key',
          name: 'Legacy DB 02',
          group: 'Staging',
          tags: ['db'],
          host: '10.0.2.21',
          port: 2222,
          username: 'postgres',
          authMethod: 'key_file',
          keyPath: 'C:\\missing\\nonexistent_id_rsa',
          notes: '',
          pinned: false,
          createdAt: 1700000000000,
          updatedAt: 1700000000000
        }
      ]
    }
  }
})
